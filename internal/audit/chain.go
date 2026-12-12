package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
)

// GenesisHash is the predecessor of the first audit record and the initial
// audit_chain.last_hash value. It is 64 lowercase hex zeros so it has the same
// shape as every later record hash.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// ChainHead anchors the tail of the chain. Comparing a verified chain with a
// separately stored head is what makes deletion of the last record detectable;
// an internal gap only detects deleted middle records.
type ChainHead struct {
	LastSeq  int64
	LastHash string
}

// ChainHeadOf returns the head implied by events in chain order.
func ChainHeadOf(events []Event) ChainHead {
	if len(events) == 0 {
		return ChainHead{LastSeq: 0, LastHash: GenesisHash}
	}
	last := events[len(events)-1]
	return ChainHead{LastSeq: last.ChainSeq, LastHash: last.RecordHash}
}

// BreakKind classifies the first integrity failure found by the verifier.
type BreakKind string

const (
	BreakSequence       BreakKind = "CHAIN_SEQUENCE"
	BreakPrevHash       BreakKind = "PREV_RECORD_HASH"
	BreakRecordHash     BreakKind = "RECORD_HASH"
	BreakHead           BreakKind = "CHAIN_HEAD"
	BreakBatchCanonical BreakKind = "BATCH_CANONICAL"
	BreakBatchHash      BreakKind = "BATCH_HASH"
	BreakBatchSignature BreakKind = "BATCH_SIGNATURE"
	BreakBatchKey       BreakKind = "BATCH_KEY"
	BreakEnvelope       BreakKind = "ENVELOPE"
)

// Issue is the first chain or batch verification failure. Index is the
// zero-based position in the supplied record/envelope stream.
type Issue struct {
	Index    int
	ChainSeq int64
	EventID  string
	Kind     BreakKind
	Reason   string
}

func (i *Issue) Error() string {
	if i == nil {
		return ""
	}
	return fmt.Sprintf("audit %s break at chain_seq=%d event_id=%s: %s",
		i.Kind, i.ChainSeq, i.EventID, i.Reason)
}

// ChainedRecord is the verifier's view of one projected audit record. Event is
// the projected contract event (JSON); the chain fields are the stored columns.
type ChainedRecord struct {
	ChainSeq       int64
	EventID        string
	PrevRecordHash string
	RecordHash     string
	ProjectedEvent []byte
}

// RecordHash computes the S7 record hash:
//
//	SHA256(JCS(projected_contract_event with Record_Hash removed and
//	           Prev_Record_Hash set to prev))
//
// The record hash therefore never covers itself, and Prev_Record_Hash is part
// of the preimage even when the stored payload did not contain it.
func RecordHash(projectedEvent []byte, prev string) (string, error) {
	value, err := decodeCanonicalValue(projectedEvent)
	if err != nil {
		return "", fmt.Errorf("decode projected audit event: %w", err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return "", errors.New("projected audit event is not a JSON object")
	}
	delete(object, "Record_Hash")
	object["Prev_Record_Hash"] = prev
	preimage, err := CanonicalizeValue(object)
	if err != nil {
		return "", fmt.Errorf("canonicalize audit record preimage: %w", err)
	}
	digest := sha256.Sum256(preimage)
	return hex.EncodeToString(digest[:]), nil
}

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// VerifyChain verifies records in chain_seq order against genesis. It returns
// the first break or nil when the chain is internally contiguous and every hash
// matches.
func VerifyChain(events []Event) *Issue {
	records := make([]ChainedRecord, 0, len(events))
	for _, event := range events {
		projected, err := ProjectEvent(event)
		if err != nil {
			return &Issue{
				Index:    len(records),
				ChainSeq: event.ChainSeq,
				EventID:  event.EventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("cannot project event: %v", err),
			}
		}
		records = append(records, ChainedRecord{
			ChainSeq:       event.ChainSeq,
			EventID:        event.EventID,
			PrevRecordHash: event.PrevRecordHash,
			RecordHash:     event.RecordHash,
			ProjectedEvent: projected,
		})
	}
	return VerifyRecords(records)
}

// VerifyChainHead verifies the chain and then compares its tail with head. Use
// this whenever the caller has an independently stored anchor such as
// audit_chain or an export manifest.
func VerifyChainHead(events []Event, head ChainHead) *Issue {
	if issue := VerifyChain(events); issue != nil {
		return issue
	}
	got := ChainHeadOf(events)
	if got.LastSeq != head.LastSeq || got.LastHash != head.LastHash {
		return &Issue{
			Index:    len(events),
			ChainSeq: head.LastSeq,
			EventID:  "chain-head",
			Kind:     BreakHead,
			Reason: fmt.Sprintf("chain head is seq=%d hash=%s, want seq=%d hash=%s",
				got.LastSeq, got.LastHash, head.LastSeq, head.LastHash),
		}
	}
	return nil
}

// VerifyRecords is the record-level verifier used by both the persisted store
// path and the JSONL envelope path.
func VerifyRecords(records []ChainedRecord) *Issue {
	prev := GenesisHash
	for index, record := range records {
		wantSeq := int64(index + 1)
		if record.ChainSeq != wantSeq {
			return &Issue{
				Index:    index,
				ChainSeq: record.ChainSeq,
				EventID:  record.EventID,
				Kind:     BreakSequence,
				Reason:   fmt.Sprintf("chain_seq is %d, want %d (missing or reordered record)", record.ChainSeq, wantSeq),
			}
		}
		if record.PrevRecordHash != prev {
			return &Issue{
				Index:    index,
				ChainSeq: record.ChainSeq,
				EventID:  record.EventID,
				Kind:     BreakPrevHash,
				Reason:   fmt.Sprintf("prev_record_hash is %s, want %s", record.PrevRecordHash, prev),
			}
		}
		wantHash, err := RecordHash(record.ProjectedEvent, prev)
		if err != nil {
			return &Issue{
				Index:    index,
				ChainSeq: record.ChainSeq,
				EventID:  record.EventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("cannot calculate record hash: %v", err),
			}
		}
		if record.RecordHash != wantHash {
			return &Issue{
				Index:    index,
				ChainSeq: record.ChainSeq,
				EventID:  record.EventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("record_hash is %s, want %s", record.RecordHash, wantHash),
			}
		}
		prev = record.RecordHash
	}
	return nil
}

// Envelope is one JSONL line shared with the T58 WORM exporter. Event is the
// projected contract event with the server chain columns applied; the batch
// object is present when the record was ingested through /v1/audit/events.
type Envelope struct {
	Event          json.RawMessage `json:"event"`
	ChainSeq       int64           `json:"chain_seq"`
	PrevRecordHash string          `json:"prev_record_hash"`
	RecordHash     string          `json:"record_hash"`
	Batch          *BatchEnvelope  `json:"batch,omitempty"`
}

// BatchEnvelope carries the canonical bytes and detached device signature a
// T58 batch was verified with, so an offline verifier can re-check the batch
// without trusting the CA's stored JSON.
type BatchEnvelope struct {
	BatchID        string         `json:"batch_id,omitempty"`
	DeviceUUID     string         `json:"device_uuid,omitempty"`
	CanonicalBytes string         `json:"canonical_bytes"` // standard base64
	Signature      BatchSignature `json:"signature"`
}

// BatchSignature mirrors the contract BatchSignature object.
type BatchSignature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
	SignedAt  string `json:"signed_at,omitempty"`
	BatchHash string `json:"batch_hash"`
}

// DecodeEnvelopeJSONL reads one JSON envelope per non-empty line. The scanner
// bounds the size of a single line; callers that need constant memory can apply
// the same checks incrementally.
func DecodeEnvelopeJSONL(reader io.Reader) ([]Envelope, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	var envelopes []Envelope
	line := 0
	for scanner.Scan() {
		line++
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		var envelope Envelope
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return nil, fmt.Errorf("decode audit envelope line %d: %w", line, err)
		}
		if len(envelope.Event) == 0 {
			return nil, fmt.Errorf("decode audit envelope line %d: event is missing", line)
		}
		envelopes = append(envelopes, envelope)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read audit envelopes: %w", err)
	}
	return envelopes, nil
}

// VerifyEnvelopes verifies chain order/hashes and, when present, each batch's
// canonical bytes, batch_hash and device signature. publicKeyPEM is the
// enrolled device key used for the batch signature; without it a batch that
// carries a signature is reported as a missing-key break rather than silently
// accepted.
func VerifyEnvelopes(envelopes []Envelope, publicKeyPEM string) *Issue {
	prev := GenesisHash
	for index, envelope := range envelopes {
		eventID := envelopeEventID(envelope.Event)
		wantSeq := int64(index + 1)
		if envelope.ChainSeq != wantSeq {
			return &Issue{
				Index:    index,
				ChainSeq: envelope.ChainSeq,
				EventID:  eventID,
				Kind:     BreakSequence,
				Reason:   fmt.Sprintf("chain_seq is %d, want %d (missing or reordered record)", envelope.ChainSeq, wantSeq),
			}
		}
		if envelope.PrevRecordHash != prev {
			return &Issue{
				Index:    index,
				ChainSeq: envelope.ChainSeq,
				EventID:  eventID,
				Kind:     BreakPrevHash,
				Reason:   fmt.Sprintf("prev_record_hash is %s, want %s", envelope.PrevRecordHash, prev),
			}
		}
		wantHash, err := RecordHash(envelope.Event, prev)
		if err != nil {
			return &Issue{
				Index:    index,
				ChainSeq: envelope.ChainSeq,
				EventID:  eventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("cannot calculate record hash: %v", err),
			}
		}
		if envelope.RecordHash != wantHash {
			return &Issue{
				Index:    index,
				ChainSeq: envelope.ChainSeq,
				EventID:  eventID,
				Kind:     BreakRecordHash,
				Reason:   fmt.Sprintf("record_hash is %s, want %s", envelope.RecordHash, wantHash),
			}
		}
		if envelope.Batch != nil {
			if issue := verifyBatch(index, envelope.ChainSeq, eventID, envelope.Batch, publicKeyPEM); issue != nil {
				return issue
			}
		}
		prev = envelope.RecordHash
	}
	return nil
}

func verifyBatch(index int, chainSeq int64, eventID string, batch *BatchEnvelope, publicKeyPEM string) *Issue {
	if batch.Signature.Algorithm != "ED25519" && batch.Signature.Algorithm != "ECDSA_P256" {
		return &Issue{Index: index, ChainSeq: chainSeq, EventID: eventID, Kind: BreakBatchSignature,
			Reason: fmt.Sprintf("unsupported batch signature algorithm %q", batch.Signature.Algorithm)}
	}
	canonical, err := base64.StdEncoding.DecodeString(batch.CanonicalBytes)
	if err != nil {
		return &Issue{Index: index, ChainSeq: chainSeq, EventID: eventID, Kind: BreakBatchCanonical,
			Reason: fmt.Sprintf("canonical_bytes is not base64: %v", err)}
	}
	recanonical, err := CanonicalJSON(canonical)
	if err != nil || !bytes.Equal(recanonical, canonical) {
		return &Issue{Index: index, ChainSeq: chainSeq, EventID: eventID, Kind: BreakBatchCanonical,
			Reason: "canonical_bytes is not RFC 8785 canonical JSON"}
	}
	wantHash := SHA256Hex(canonical)
	if batch.Signature.BatchHash != wantHash {
		return &Issue{Index: index, ChainSeq: chainSeq, EventID: eventID, Kind: BreakBatchHash,
			Reason: fmt.Sprintf("batch_hash is %s, want %s", batch.Signature.BatchHash, wantHash)}
	}
	if strings.TrimSpace(publicKeyPEM) == "" {
		return &Issue{Index: index, ChainSeq: chainSeq, EventID: eventID, Kind: BreakBatchKey,
			Reason: "batch signature present but no device public key was supplied"}
	}
	if err := approvalassert.Verify(publicKeyPEM, canonical, batch.Signature.Signature); err != nil {
		return &Issue{Index: index, ChainSeq: chainSeq, EventID: eventID, Kind: BreakBatchSignature,
			Reason: fmt.Sprintf("batch signature verification failed: %v", err)}
	}
	return nil
}

func envelopeEventID(raw json.RawMessage) string {
	var envelope struct {
		EventID string `json:"EventID"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ""
	}
	return envelope.EventID
}
