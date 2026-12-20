package audit

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
)

// T61 WORM export file format.
//
// A batch is exported as exactly one JSONL file whose first line is a header.
// The header carries the batch metadata once (including the base64 RFC 8785
// canonical bytes and the detached device signature), the chain anchor of the
// file (start_seq/prev_record_hash) and the chain head it must end on
// (end_seq/head_hash). Every following line is one projected audit event with
// its chain columns and the batch_id it belongs to; it never repeats the
// canonical bytes.
//
// That is a deliberate change from the T58 format, where every event line
// embedded the whole batch payload. A legal 500-event batch of ~8 MiB grew to
// hundreds of megabytes of repeated base64 and could exhaust the exporter.
//
// CA-originated events (batch_id IS NULL) have no batch provenance, so they are
// written to a separate anchored file with an anchor_header and no signature.
const (
	// ExportFormatVersion is the on-disk format version of the per-batch JSONL
	// file. VerifyExportHeader rejects any other value.
	ExportFormatVersion = 1

	// Record types used by the first (header) and following (event) lines.
	ExportRecordTypeBatchHeader  = "batch_header"
	ExportRecordTypeAnchorHeader = "anchor_header"
	ExportRecordTypeEvent        = "event"

	// ExportSourceDevice marks a file written for a device batch and
	// ExportSourceCA marks an anchored file of CA-originated events.
	ExportSourceDevice = "DEVICE"
	ExportSourceCA     = "CA"
)

// MaxExportLineBytes bounds one export JSONL line. The header embeds the batch
// canonical bytes as standard base64, which is 4/3 of MaxAuditBatchBytes, plus
// the signature and chain fields; every event line is smaller than the batch it
// came from. The limit therefore has to stay above 4/3 x MaxAuditBatchBytes or a
// legal maximum-size batch would fail to read back.
const MaxExportLineBytes = (MaxAuditBatchBytes*4)/3 + 256*1024

// ExportHeader is the first line of one export file. For a batch file it is the
// batch metadata; for a CA file it only anchors the events. ReceivedAt is the
// stored audit_batches.received_at and never the export wall clock, so a retried
// export of the same rows produces byte-identical content.
type ExportHeader struct {
	FormatVersion  int             `json:"format_version"`
	RecordType     string          `json:"record_type"`
	Source         string          `json:"source"`
	BatchID        string          `json:"batch_id,omitempty"`
	DeviceUUID     string          `json:"device_uuid,omitempty"`
	BatchHash      string          `json:"batch_hash,omitempty"`
	CanonicalBytes string          `json:"canonical_bytes,omitempty"` // standard base64 of RFC 8785 bytes
	Signature      *BatchSignature `json:"signature,omitempty"`
	ReceivedAt     string          `json:"received_at,omitempty"`
	StartSeq       int64           `json:"start_seq"`
	EndSeq         int64           `json:"end_seq"`
	PrevRecordHash string          `json:"prev_record_hash"`
	HeadHash       string          `json:"head_hash"`
	EventCount     int             `json:"event_count"`
	// RejectedEventIDs lists signed batch events the CA rejected per event
	// (for example BREAK_GLASS_ACTIVATION timing violations). They are not
	// chain/outbox events, but the full signed canonical batch still contains
	// them; membership verification excludes exactly these signed IDs.
	RejectedEventIDs []string `json:"rejected_event_ids,omitempty"`
}

// ExportRecord is one event line of an export file. Event is the projected
// contract event (including the stored Prev_Record_Hash/Record_Hash) and the
// chain columns repeat the stored link so the verifier does not have to trust
// the projection.
type ExportRecord struct {
	RecordType     string          `json:"record_type"`
	Event          json.RawMessage `json:"event"`
	ChainSeq       int64           `json:"chain_seq"`
	PrevRecordHash string          `json:"prev_record_hash"`
	RecordHash     string          `json:"record_hash"`
	BatchID        string          `json:"batch_id,omitempty"`
	EventID        string          `json:"-"`

	// eventMap caches the decoded event object from the strict single-pass
	// verifier so membership/identity checks need not re-parse the JSON.
	eventMap map[string]any
}

var (
	exportBatchHeaderFields = map[string]struct{}{
		"format_version": {}, "record_type": {}, "source": {}, "batch_id": {},
		"device_uuid": {}, "batch_hash": {}, "canonical_bytes": {}, "signature": {},
		"received_at": {}, "start_seq": {}, "end_seq": {}, "prev_record_hash": {},
		"head_hash": {}, "event_count": {}, "rejected_event_ids": {},
	}
	// An anchor_header (CA-originated file) has no batch provenance. Its strict
	// field set is deliberately narrower than a batch header so an
	// unauthenticated header cannot carry device_uuid/batch_hash/received_at or
	// any rejected_event_ids metadata.
	exportAnchorHeaderFields = map[string]struct{}{
		"format_version": {}, "record_type": {}, "source": {},
		"start_seq": {}, "end_seq": {}, "prev_record_hash": {},
		"head_hash": {}, "event_count": {},
	}
	exportSignatureFields = map[string]struct{}{
		"algorithm": {}, "key_id": {}, "signature": {}, "signed_at": {}, "batch_hash": {},
	}
	exportRecordFields = map[string]struct{}{
		"record_type": {}, "event": {}, "chain_seq": {}, "prev_record_hash": {},
		"record_hash": {}, "batch_id": {},
	}
)

// decodeStrictExportObject rejects duplicate object keys, trailing data and
// non-object values. The offline verifier may not silently swallow a field or
// duplicate key that the format does not define, because an unauthenticated
// header or record extension would otherwise sit outside every semantic check.
func decodeStrictExportObject(raw []byte, label string) (map[string]any, error) {
	value, err := decodeCanonicalValue(bytes.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a JSON object", label)
	}
	return object, nil
}

func checkExportFields(object map[string]any, allowed map[string]struct{}, label string) error {
	for key := range object {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("%s has unknown field %q", label, key)
		}
	}
	return nil
}

func decodeStrictExportJSON(raw []byte, allowed map[string]struct{}, out any, label string) (map[string]any, error) {
	object, err := decodeStrictExportObject(raw, label)
	if err != nil {
		return nil, err
	}
	if err := checkExportFields(object, allowed, label); err != nil {
		return nil, err
	}
	if out != nil {
		if err := json.Unmarshal(bytes.TrimSpace(raw), out); err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
	}
	return object, nil
}

// decodeStrictExportRecord decodes one export event line once, preserving the
// exact event bytes while reusing the decoded event object for hash/schema and
// membership verification.
func decodeStrictExportRecord(raw []byte) (ExportRecord, map[string]any, error) {
	parser := canonicalParser{data: raw}
	parser.skipWhitespace()
	if parser.pos >= len(parser.data) || parser.data[parser.pos] != '{' {
		return ExportRecord{}, nil, errors.New("record is not a JSON object")
	}
	parser.depth++
	if parser.depth > maxCanonicalJSONDepth {
		return ExportRecord{}, nil, errors.New("record exceeds maximum nesting depth")
	}
	parser.pos++
	parser.skipWhitespace()
	object := make(map[string]any, len(exportRecordFields))
	spans := make(map[string][2]int, len(exportRecordFields))
	if parser.pos < len(parser.data) && parser.data[parser.pos] == '}' {
		parser.pos++
	} else {
		for {
			parser.skipWhitespace()
			if parser.pos >= len(parser.data) || parser.data[parser.pos] != '"' {
				return ExportRecord{}, nil, errors.New("record object key is not a string")
			}
			key, err := parser.parseString()
			if err != nil {
				return ExportRecord{}, nil, err
			}
			if _, duplicate := object[key]; duplicate {
				return ExportRecord{}, nil, fmt.Errorf("duplicate export record key %q", key)
			}
			parser.skipWhitespace()
			if parser.pos >= len(parser.data) || parser.data[parser.pos] != ':' {
				return ExportRecord{}, nil, errors.New("record object is missing ':'")
			}
			parser.pos++
			parser.skipWhitespace()
			start := parser.pos
			value, err := parser.parseValue()
			if err != nil {
				return ExportRecord{}, nil, err
			}
			end := parser.pos
			object[key] = value
			spans[key] = [2]int{start, end}
			parser.skipWhitespace()
			if parser.pos >= len(parser.data) {
				return ExportRecord{}, nil, errors.New("record object is not closed")
			}
			switch parser.data[parser.pos] {
			case ',':
				parser.pos++
				continue
			case '}':
				parser.pos++
			default:
				return ExportRecord{}, nil, errors.New("record object is not closed")
			}
			break
		}
	}
	parser.skipWhitespace()
	if parser.pos != len(parser.data) {
		return ExportRecord{}, nil, errors.New("record has trailing data")
	}
	if err := checkExportFields(object, exportRecordFields, "export record"); err != nil {
		return ExportRecord{}, nil, err
	}
	var record ExportRecord
	stringField := func(key string) (string, error) {
		value, ok := object[key]
		if !ok {
			return "", nil
		}
		text, ok := value.(string)
		if !ok {
			return "", fmt.Errorf("export record field %q must be a string", key)
		}
		return text, nil
	}
	var err error
	if record.RecordType, err = stringField("record_type"); err != nil {
		return ExportRecord{}, nil, err
	}
	if record.PrevRecordHash, err = stringField("prev_record_hash"); err != nil {
		return ExportRecord{}, nil, err
	}
	if record.RecordHash, err = stringField("record_hash"); err != nil {
		return ExportRecord{}, nil, err
	}
	if record.BatchID, err = stringField("batch_id"); err != nil {
		return ExportRecord{}, nil, err
	}
	if value, ok := object["chain_seq"]; ok {
		number, ok := value.(json.Number)
		if !ok {
			return ExportRecord{}, nil, errors.New("export record field \"chain_seq\" must be an integer")
		}
		record.ChainSeq, err = number.Int64()
		if err != nil {
			return ExportRecord{}, nil, fmt.Errorf("export record field \"chain_seq\": %w", err)
		}
	}
	eventMap, _ := object["event"].(map[string]any)
	if id, ok := eventMap["EventID"].(string); ok {
		record.EventID = id
	}
	if span, ok := spans["event"]; ok {
		record.Event = append(json.RawMessage(nil), raw[span[0]:span[1]]...)
	}
	return record, eventMap, nil
}

// canonicalUTCTimestamp parses an RFC3339Nano timestamp and requires the
// canonical normalized UTC spelling used by the export format: a Z suffix (no
// numeric offset) and no non-canonical fractional precision (Go's RFC3339Nano
// drops trailing fractional zeros, so an input that does not round-trip is
// rejected).
func canonicalUTCTimestamp(text string) (time.Time, error) {
	return canonicalUTCTimestampCached(text, nil)
}

func canonicalUTCTimestampCached(text string, cache timestampParseCache) (time.Time, error) {
	if cache != nil {
		if entry, ok := cache[text]; ok {
			if text != entry.normalized {
				return time.Time{}, fmt.Errorf("%q is not normalized UTC RFC3339Nano", text)
			}
			return entry.at, nil
		}
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("not RFC3339Nano: %w", err)
	}
	at := parsed.UTC()
	normalized := at.Format(time.RFC3339Nano)
	if cache != nil {
		cache[text] = parsedTimestamp{at: at, normalized: normalized, micro: at.Truncate(time.Microsecond).Format(time.RFC3339Nano)}
	}
	if text != normalized {
		return time.Time{}, fmt.Errorf("%q is not normalized UTC RFC3339Nano", text)
	}
	return at, nil
}

// ExportFile is one verified export file: its header plus the event records in
// file order.
type ExportFile struct {
	Header  ExportHeader
	Records []ExportRecord
}

// Head returns the chain head the verified file ends on.
func (f *ExportFile) Head() ChainHead {
	return ChainHead{LastSeq: f.Header.EndSeq, LastHash: f.Header.HeadHash}
}

// EncodeExportHeader renders the header line (with its trailing newline). The
// encoding is deterministic: struct field order, no wall clock, no map.
func EncodeExportHeader(header ExportHeader) ([]byte, error) {
	if header.FormatVersion == 0 {
		header.FormatVersion = ExportFormatVersion
	}
	raw, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("encode audit export header: %w", err)
	}
	if len(raw)+1 > MaxExportLineBytes {
		return nil, fmt.Errorf("audit export header is %d bytes, limit is %d",
			len(raw)+1, MaxExportLineBytes)
	}
	return append(raw, '\n'), nil
}

// AppendExportRecord appends one event line (including its trailing newline) to
// dst directly, avoiding reflection/struct marshalling on the export hot path.
// The field order and escaping match EncodeExportRecord.
func AppendExportRecord(dst []byte, record ExportRecord) ([]byte, error) {
	if record.RecordType == "" {
		record.RecordType = ExportRecordTypeEvent
	}
	start := len(dst)
	dst = append(dst, `{"record_type":`...)
	dst = appendJSONQuoted(dst, record.RecordType)
	dst = append(dst, `,"event":`...)
	dst = append(dst, record.Event...)
	dst = append(dst, `,"chain_seq":`...)
	dst = strconv.AppendInt(dst, record.ChainSeq, 10)
	dst = append(dst, `,"prev_record_hash":`...)
	dst = appendJSONQuoted(dst, record.PrevRecordHash)
	dst = append(dst, `,"record_hash":`...)
	dst = appendJSONQuoted(dst, record.RecordHash)
	if record.BatchID != "" {
		dst = append(dst, `,"batch_id":`...)
		dst = appendJSONQuoted(dst, record.BatchID)
	}
	dst = append(dst, '}', '\n')
	if len(dst)-start > MaxExportLineBytes {
		return dst[:start], fmt.Errorf("audit export record is %d bytes, limit is %d",
			len(dst)-start-1, MaxExportLineBytes)
	}
	return dst, nil
}

func appendJSONQuoted(dst []byte, value string) []byte {
	const hexDigits = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(value); {
		c := value[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\b':
				dst = append(dst, `\b`...)
			case c == '\f':
				dst = append(dst, `\f`...)
			case c == '\n':
				dst = append(dst, `\n`...)
			case c == '\r':
				dst = append(dst, `\r`...)
			case c == '\t':
				dst = append(dst, `\t`...)
			case c < 0x20:
				dst = append(dst, `\u00`...)
				dst = append(dst, hexDigits[c>>4], hexDigits[c&0x0f])
			case c == '<':
				dst = append(dst, `\u003c`...)
			case c == '>':
				dst = append(dst, `\u003e`...)
			case c == '&':
				dst = append(dst, `\u0026`...)
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, `\ufffd`...)
			i++
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			dst = append(dst, `\u202`...)
			dst = append(dst, hexDigits[r&0x0f])
			i += size
			continue
		}
		dst = append(dst, value[i:i+size]...)
		i += size
	}
	return append(dst, '"')
}

// EncodeExportRecord renders one event line (with its trailing newline).
func EncodeExportRecord(record ExportRecord) ([]byte, error) {
	return AppendExportRecord(nil, record)
}

// DeviceKeyLookup resolves every public key that may have signed a batch for a
// device. A device can rotate keys, so more than one candidate is returned and
// the verifier accepts the batch when any candidate verifies it. The lookup is
// keyed by the contract device UUID, which is what signature.key_id names, not
// by a key fingerprint.
type DeviceKeyLookup func(deviceUUID string) ([]string, error)

// SingleDeviceKey returns a lookup that uses one PEM key for every device. It
// preserves the legacy -device-public-key behaviour; an empty key means no
// candidate is available and a signed batch is reported as missing its key.
func SingleDeviceKey(publicKeyPEM string) DeviceKeyLookup {
	return func(string) ([]string, error) {
		if strings.TrimSpace(publicKeyPEM) == "" {
			return nil, nil
		}
		return []string{publicKeyPEM}, nil
	}
}

// VerifyExportHeader validates the header on its own: format version, record
// type, chain range and, for a batch file, the canonical bytes, batch hash and
// detached device signature. Cross-file anchoring is VerifyExportChain's job,
// because a file may legitimately start at a purged prefix.
func VerifyExportHeader(header ExportHeader, publicKeyPEM string) error {
	return VerifyExportHeaderWithKeys(header, SingleDeviceKey(publicKeyPEM))
}

// VerifyExportHeaderWithKeys is VerifyExportHeader with multi-device and
// multi-key lookup. The batch signature is checked against every candidate key
// configured for header.DeviceUUID.
func VerifyExportHeaderWithKeys(header ExportHeader, lookup DeviceKeyLookup) error {
	return verifyExportHeaderWithKeys(header, lookup, true)
}

func verifyExportHeaderWithKeys(header ExportHeader, lookup DeviceKeyLookup, checkCanonical bool) error {
	if header.FormatVersion != ExportFormatVersion {
		return fmt.Errorf("export format_version is %d, want %d",
			header.FormatVersion, ExportFormatVersion)
	}
	switch header.RecordType {
	case ExportRecordTypeBatchHeader:
		if header.Source != ExportSourceDevice {
			return fmt.Errorf("batch header source is %q, want %q", header.Source, ExportSourceDevice)
		}
		if header.BatchID == "" || header.DeviceUUID == "" || header.BatchHash == "" {
			return fmt.Errorf("batch header is missing batch_id/device_uuid/batch_hash")
		}
		if strings.TrimSpace(header.ReceivedAt) == "" {
			return fmt.Errorf("batch header is missing received_at")
		}
		if _, err := canonicalUTCTimestamp(header.ReceivedAt); err != nil {
			return fmt.Errorf("batch header received_at is not canonical UTC RFC3339Nano: %w", err)
		}
		if header.Signature == nil {
			return fmt.Errorf("batch header is missing the batch signature")
		}
		if strings.TrimSpace(header.Signature.SignedAt) == "" {
			return fmt.Errorf("batch header signature is missing signed_at")
		}
		if _, err := canonicalUTCTimestamp(header.Signature.SignedAt); err != nil {
			return fmt.Errorf("batch header signature.signed_at is not canonical UTC RFC3339Nano: %w", err)
		}
		if err := verifyHeaderBatchSignatureWithCanonicalCheck(header, lookup, checkCanonical); err != nil {
			return err
		}
	case ExportRecordTypeAnchorHeader:
		if header.Source != ExportSourceCA {
			return fmt.Errorf("anchor header source is %q, want %q", header.Source, ExportSourceCA)
		}
		if header.BatchID != "" || header.DeviceUUID != "" || header.BatchHash != "" ||
			header.CanonicalBytes != "" || header.Signature != nil || header.ReceivedAt != "" ||
			len(header.RejectedEventIDs) != 0 {
			return fmt.Errorf("anchor header must not carry batch provenance")
		}
	default:
		return fmt.Errorf("export record_type is %q, want %q or %q",
			header.RecordType, ExportRecordTypeBatchHeader, ExportRecordTypeAnchorHeader)
	}
	if header.StartSeq < 1 {
		return fmt.Errorf("export start_seq is %d, want at least 1", header.StartSeq)
	}
	if header.EndSeq < header.StartSeq {
		return fmt.Errorf("export end_seq %d is before start_seq %d", header.EndSeq, header.StartSeq)
	}
	if header.EventCount != int(header.EndSeq-header.StartSeq+1) {
		return fmt.Errorf("export event_count is %d, want %d for chain_seq %d..%d",
			header.EventCount, header.EndSeq-header.StartSeq+1, header.StartSeq, header.EndSeq)
	}
	if !validHash(header.PrevRecordHash) {
		return fmt.Errorf("export prev_record_hash %q is not 64 lowercase hex characters", header.PrevRecordHash)
	}
	if !validHash(header.HeadHash) {
		return fmt.Errorf("export head_hash %q is not 64 lowercase hex characters", header.HeadHash)
	}
	return nil
}

func verifyHeaderBatchSignature(header ExportHeader, lookup DeviceKeyLookup) error {
	return verifyHeaderBatchSignatureWithCanonicalCheck(header, lookup, true)
}

func verifyHeaderBatchSignatureWithCanonicalCheck(header ExportHeader, lookup DeviceKeyLookup, checkCanonical bool) error {
	if header.Signature.Algorithm != "ED25519" && header.Signature.Algorithm != "ECDSA_P256" {
		return fmt.Errorf("export batch signature algorithm %q is not ED25519 or ECDSA_P256",
			header.Signature.Algorithm)
	}
	if !SameUUIDValue(header.Signature.KeyID, header.DeviceUUID) {
		return fmt.Errorf("export batch signature key_id %q does not match device_uuid %q",
			header.Signature.KeyID, header.DeviceUUID)
	}
	canonical, err := base64.StdEncoding.DecodeString(header.CanonicalBytes)
	if err != nil {
		return fmt.Errorf("export canonical_bytes is not base64: %w", err)
	}
	if checkCanonical {
		recanonical, err := CanonicalJSON(canonical)
		if err != nil || !bytes.Equal(recanonical, canonical) {
			return fmt.Errorf("export canonical_bytes is not RFC 8785 canonical JSON")
		}
	}
	if want := SHA256Hex(canonical); header.Signature.BatchHash != want || header.BatchHash != want {
		return fmt.Errorf("export batch_hash %q does not match the canonical bytes (want %s)",
			header.Signature.BatchHash, want)
	}
	if header.Signature.BatchHash != header.BatchHash {
		return fmt.Errorf("export signature.batch_hash %q does not match batch_hash %q",
			header.Signature.BatchHash, header.BatchHash)
	}

	var candidates []string
	if lookup != nil {
		candidates, err = lookup(header.DeviceUUID)
		if err != nil {
			return fmt.Errorf("export batch signature verification failed: resolve public keys for device_uuid %q: %w",
				header.DeviceUUID, err)
		}
	}
	if len(candidates) == 0 {
		return fmt.Errorf("export batch signature verification failed: no public key for device_uuid %q",
			header.DeviceUUID)
	}
	var failures []string
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		if err := approvalassert.Verify(candidate, canonical, header.Signature.Signature); err == nil {
			return nil
		} else {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) == 0 {
		return fmt.Errorf("export batch signature verification failed: no public key for device_uuid %q",
			header.DeviceUUID)
	}
	return fmt.Errorf("export batch signature verification failed: none of %d public keys for device_uuid %q verifies the batch signature: %s",
		len(failures), header.DeviceUUID, strings.Join(failures, "; "))
}

// ReadExportFile streams one export file: it verifies the header, then verifies
// every event line from the header anchor (chain contiguity, predecessor link,
// record hash, batch_id membership) and the header head. It returns the first
// break as an *Issue so callers can report a chain position, and a plain error
// for a malformed file. Memory use is one line plus the records, never the whole
// file reinterpreted as one string.
func ReadExportFile(reader io.Reader, publicKeyPEM string) (*ExportFile, error) {
	return ReadExportFileWithKeys(reader, SingleDeviceKey(publicKeyPEM))
}

// ReadExportFileWithKeys is ReadExportFile with multi-device, multi-key lookup.
// After the chain and header are verified it also proves batch membership: every
// event in the signed canonical batch must appear exactly once with identical
// normalized content, and the file may not contain extra events.
func ReadExportFileWithKeys(reader io.Reader, lookup DeviceKeyLookup) (*ExportFile, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), MaxExportLineBytes)

	timestampCache := make(timestampParseCache, 4)
	var (
		file  *ExportFile
		prev  string
		seq   int64
		count int
		line  int
	)
	for scanner.Scan() {
		line++
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		if file == nil {
			label := fmt.Sprintf("decode export header on line %d", line)
			headerFields, err := decodeStrictExportObject(raw, label)
			if err != nil {
				return nil, err
			}
			allowedHeaderFields := exportBatchHeaderFields
			if recordType, _ := headerFields["record_type"].(string); recordType == ExportRecordTypeAnchorHeader {
				allowedHeaderFields = exportAnchorHeaderFields
			}
			if err := checkExportFields(headerFields, allowedHeaderFields, label); err != nil {
				return nil, err
			}
			var header ExportHeader
			if err := json.Unmarshal(bytes.TrimSpace(raw), &header); err != nil {
				return nil, fmt.Errorf("%s: %w", label, err)
			}
			if signatureValue, ok := headerFields["signature"]; ok && signatureValue != nil {
				signatureObject, ok := signatureValue.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("export header line %d signature is not an object", line)
				}
				for key := range signatureObject {
					if _, ok := exportSignatureFields[key]; !ok {
						return nil, fmt.Errorf("export header line %d signature has unknown field %q", line, key)
					}
				}
			}
			if header.RecordType == ExportRecordTypeEvent {
				return nil, fmt.Errorf("export file line %d is an event, want a header first", line)
			}
			if err := verifyExportHeaderWithKeys(header, lookup, false); err != nil {
				return nil, err
			}
			// Preallocate for a normal file but never trust event_count for an
			// allocation: a crafted header must not reserve gigabytes.
			capacity := header.EventCount
			if capacity > 4096 {
				capacity = 4096
			}
			file = &ExportFile{
				Header:  header,
				Records: make([]ExportRecord, 0, capacity),
			}
			prev = header.PrevRecordHash
			seq = header.StartSeq
			continue
		}
		record, eventMap, err := decodeStrictExportRecord(raw)
		if err != nil {
			return nil, fmt.Errorf("decode export record on line %d: %w", line, err)
		}
		switch record.RecordType {
		case ExportRecordTypeEvent:
		case ExportRecordTypeBatchHeader, ExportRecordTypeAnchorHeader:
			return nil, fmt.Errorf("export file line %d: a second header is not allowed", line)
		default:
			return nil, fmt.Errorf("export record_type on line %d is %q, want %q",
				line, record.RecordType, ExportRecordTypeEvent)
		}
		if len(record.Event) == 0 {
			return nil, fmt.Errorf("export record on line %d is missing the event", line)
		}
		eventID := exportEventIDMap(eventMap)
		if eventID == "" {
			eventID = exportRecordEventID(record.Event)
		}
		if record.ChainSeq != seq {
			return nil, &Issue{
				Index:    count,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakSequence,
				Reason: fmt.Sprintf("chain_seq is %d, want %d (missing, reordered or purged record)",
					record.ChainSeq, seq),
			}
		}
		if record.PrevRecordHash != prev {
			return nil, &Issue{
				Index:    count,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakPrevHash,
				Reason:   fmt.Sprintf("prev_record_hash is %s, want %s", record.PrevRecordHash, prev),
			}
		}
		wantHash, err := recordHashObject(eventMap, prev)
		if err != nil {
			return nil, &Issue{
				Index:    count,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("cannot calculate record hash: %v", err),
			}
		}
		if record.RecordHash != wantHash {
			return nil, &Issue{
				Index:    count,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("record_hash is %s, want %s", record.RecordHash, wantHash),
			}
		}
		if !SameUUIDValue(record.BatchID, file.Header.BatchID) {
			return nil, &Issue{
				Index:    count,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakEnvelope,
				Reason: fmt.Sprintf("record batch_id is %q, want the header batch_id %q",
					record.BatchID, file.Header.BatchID),
			}
		}
		if err := validateExportEventRecordMapCached(record, eventMap, timestampCache); err != nil {
			return nil, &Issue{
				Index:    count,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakEnvelope,
				Reason:   err.Error(),
			}
		}
		record.eventMap = eventMap
		file.Records = append(file.Records, record)
		prev = record.RecordHash
		seq++
		count++
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read audit export file: %w", err)
	}
	if file == nil {
		return nil, fmt.Errorf("export file is empty")
	}
	if count != file.Header.EventCount {
		return nil, &Issue{
			Index:    count,
			ChainSeq: file.Header.EndSeq,
			EventID:  "export-tail",
			Kind:     BreakHead,
			Reason: fmt.Sprintf("export file has %d event records, header says %d",
				count, file.Header.EventCount),
		}
	}
	if prev != file.Header.HeadHash {
		return nil, &Issue{
			Index:    count,
			ChainSeq: file.Header.EndSeq,
			EventID:  "export-tail",
			Kind:     BreakHead,
			Reason: fmt.Sprintf("last record hash is %s, header head_hash is %s",
				prev, file.Header.HeadHash),
		}
	}
	if file.Header.RecordType == ExportRecordTypeBatchHeader {
		if err := verifyBatchMembership(file); err != nil {
			return nil, err
		}
	}
	return file, nil
}

// validateExportEventRecord enforces the T146 event-line contract: the event
// is a schema-valid projected AuditEvent, its server-owned chain fields match
// the independent record columns, and EventTime/RecordedAt are normalized UTC
// timestamps at the microsecond precision the CA hashes and exports.
func validateExportEventRecord(record ExportRecord) error {
	value, err := decodeCanonicalValue(record.Event)
	if err != nil {
		return fmt.Errorf("decode exported event: %w", err)
	}
	event, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("exported event is not a JSON object")
	}
	return validateExportEventRecordMap(record, event)
}

func validateExportEventRecordMap(record ExportRecord, event map[string]any) error {
	return validateExportEventRecordMapCached(record, event, nil)
}

func validateExportEventRecordMapCached(record ExportRecord, event map[string]any, cache timestampParseCache) error {
	if event == nil {
		return fmt.Errorf("exported event is not a JSON object")
	}
	if err := validateEventSchemaCached("event", event, cache); err != nil {
		return fmt.Errorf("exported event is not a valid contract AuditEvent: %w", err)
	}
	prev, ok := event["Prev_Record_Hash"].(string)
	if !ok || prev != record.PrevRecordHash {
		return fmt.Errorf("event Prev_Record_Hash %v does not match record prev_record_hash %s",
			event["Prev_Record_Hash"], record.PrevRecordHash)
	}
	recordHash, ok := event["Record_Hash"].(string)
	if !ok || recordHash != record.RecordHash {
		return fmt.Errorf("event Record_Hash %v does not match record record_hash %s",
			event["Record_Hash"], record.RecordHash)
	}
	for _, field := range []string{"EventTime", "RecordedAt"} {
		text, ok := event[field].(string)
		if !ok {
			return fmt.Errorf("event %s is missing or not a string", field)
		}
		_, _, micro, err := timestampValuesCached(field, text, cache)
		if err != nil {
			return fmt.Errorf("event %s is not RFC3339Nano: %w", field, err)
		}
		if text != micro {
			return fmt.Errorf("event %s %q is not normalized UTC microsecond RFC3339Nano (want %q)",
				field, text, micro)
		}
	}
	return nil
}

// verifyBatchMembership proves the file contains exactly the events the device
// signed. The chain alone only proves the file is internally consistent: an
// attacker who can write a file could otherwise attach a valid batch signature
// to an unrelated event and keep the chain valid. Matching only EventID is also
// insufficient, so the whole normalized event object is compared.
func verifyBatchMembership(file *ExportFile) error {
	canonical, err := base64.StdEncoding.DecodeString(file.Header.CanonicalBytes)
	if err != nil {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchCanonical,
			Reason:   fmt.Sprintf("canonical_bytes is not base64: %v", err),
		}
	}
	value, err := decodeCanonicalValue(canonical)
	if err != nil {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchCanonical,
			Reason:   fmt.Sprintf("decode batch canonical bytes: %v", err),
		}
	}
	root, ok := value.(map[string]any)
	if !ok {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchCanonical,
			Reason:   "batch canonical bytes are not a JSON object",
		}
	}
	recanonical, canonicalErr := CanonicalizeValue(root)
	if canonicalErr != nil || !bytes.Equal(recanonical, canonical) {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchCanonical,
			Reason:   "export canonical_bytes is not RFC 8785 canonical JSON",
		}
	}
	membership, err := parseBatchMembershipRoot(root)
	if err != nil {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchCanonical,
			Reason:   err.Error(),
		}
	}
	if !SameUUIDValue(membership.BatchID, file.Header.BatchID) {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchCanonical,
			Reason: fmt.Sprintf("signed batch_id is %q, header says %q",
				membership.BatchID, file.Header.BatchID),
		}
	}
	if !SameUUIDValue(membership.DeviceUUID, file.Header.DeviceUUID) {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakBatchKey,
			Reason: fmt.Sprintf("signed device_uuid is %q, header says %q",
				membership.DeviceUUID, file.Header.DeviceUUID),
		}
	}
	exportedIDs := make([]string, 0, len(file.Records))
	exportedIdentities := make([][]byte, 0, len(file.Records))
	timestampCache := make(timestampParseCache, 4)
	for index, record := range file.Records {
		var (
			identity []byte
			eventID  string
			err      error
		)
		if record.eventMap != nil {
			identity, eventID, err = eventMembershipIdentityCached(record.eventMap, "event", timestampCache)
		} else {
			identity, eventID, err = ExportEventIdentity(record.Event)
		}
		if err != nil {
			return &Issue{
				Index:    index,
				ChainSeq: record.ChainSeq,
				EventID:  eventID,
				Kind:     BreakEnvelope,
				Reason:   fmt.Sprintf("cannot normalize exported event: %v", err),
			}
		}
		if eventID == "" {
			eventID = exportRecordEventID(record.Event)
		}
		exportedIDs = append(exportedIDs, eventID)
		exportedIdentities = append(exportedIdentities, identity)
	}
	if err := membership.ValidateExportMembership(file.Header.RejectedEventIDs, exportedIDs, exportedIdentities); err != nil {
		return &Issue{
			Index:    0,
			ChainSeq: file.Header.StartSeq,
			EventID:  file.Header.BatchID,
			Kind:     BreakEnvelope,
			Reason:   err.Error(),
		}
	}
	return nil
}

// VerifyExportChain links an ordered set of verified files. The first file may
// start at an arbitrary anchor (a purged prefix), but every following file must
// continue exactly where its predecessor ended and no batch may appear twice.
func VerifyExportChain(files []*ExportFile, anchor ChainAnchor) *Issue {
	anchor = anchor.Normalize()
	if len(files) == 0 {
		return nil
	}
	if !validHash(files[0].Header.PrevRecordHash) {
		return &Issue{
			ChainSeq: files[0].Header.StartSeq,
			EventID:  "export-anchor",
			Kind:     BreakPrevHash,
			Reason: fmt.Sprintf("prev_record_hash %q is not 64 lowercase hex characters",
				files[0].Header.PrevRecordHash),
		}
	}
	if files[0].Header.PrevRecordHash != anchor.StartHash {
		return &Issue{
			ChainSeq: files[0].Header.StartSeq,
			EventID:  "export-anchor",
			Kind:     BreakPrevHash,
			Reason: fmt.Sprintf("first export file links to %s, want the purge anchor %s",
				files[0].Header.PrevRecordHash, anchor.StartHash),
		}
	}
	if files[0].Header.StartSeq != anchor.StartSeq {
		return &Issue{
			ChainSeq: files[0].Header.StartSeq,
			EventID:  "export-anchor",
			Kind:     BreakSequence,
			Reason: fmt.Sprintf("first export file starts at chain_seq %d, want the purge anchor %d",
				files[0].Header.StartSeq, anchor.StartSeq),
		}
	}

	seenBatch := make(map[string]int64, len(files))
	for index, file := range files {
		if index > 0 {
			previous := files[index-1]
			if file.Header.StartSeq != previous.Header.EndSeq+1 {
				return &Issue{
					Index:    index,
					ChainSeq: file.Header.StartSeq,
					EventID:  "export-order",
					Kind:     BreakSequence,
					Reason: fmt.Sprintf("file starts at chain_seq %d, want %d after the previous file",
						file.Header.StartSeq, previous.Header.EndSeq+1),
				}
			}
			if file.Header.PrevRecordHash != previous.Header.HeadHash {
				return &Issue{
					Index:    index,
					ChainSeq: file.Header.StartSeq,
					EventID:  "export-order",
					Kind:     BreakPrevHash,
					Reason: fmt.Sprintf("file links to %s, want the previous head %s",
						file.Header.PrevRecordHash, previous.Header.HeadHash),
				}
			}
		}
		if file.Header.BatchID == "" {
			continue
		}
		batchKey := UUIDValueKey(file.Header.BatchID)
		if first, ok := seenBatch[batchKey]; ok {
			return &Issue{
				Index:    index,
				ChainSeq: file.Header.StartSeq,
				EventID:  file.Header.BatchID,
				Kind:     BreakBatchCanonical,
				Reason: fmt.Sprintf("batch %s is exported twice (chain_seq %d and %d)",
					file.Header.BatchID, first, file.Header.StartSeq),
			}
		}
		seenBatch[batchKey] = file.Header.StartSeq
	}
	return nil
}

func exportRecordEventID(raw json.RawMessage) string {
	var envelope struct {
		EventID string `json:"EventID"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ""
	}
	return envelope.EventID
}

func exportEventIDMap(event map[string]any) string {
	if event == nil {
		return ""
	}
	id, _ := event["EventID"].(string)
	return id
}
