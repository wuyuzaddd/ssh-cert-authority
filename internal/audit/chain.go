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

// ChainAnchor anchors the start of a chain that may have been purged. StartSeq
// is the earliest chain_seq still present and StartHash is the predecessor hash
// that record links to. Keeping the predecessor means a purged prefix can be
// removed without breaking verification of the surviving suffix: the anchor
// carries the hash of the last deleted record.
//
// The zero value normalizes to genesis (seq 1, 64 zeros), so callers that never
// purge keep the original behaviour.
type ChainAnchor struct {
	StartSeq  int64
	StartHash string
}

// GenesisAnchor is the anchor of a chain that has never been purged.
func GenesisAnchor() ChainAnchor {
	return ChainAnchor{StartSeq: 1, StartHash: GenesisHash}
}

// Normalize replaces an unset anchor with genesis.
func (a ChainAnchor) Normalize() ChainAnchor {
	if a.StartSeq <= 0 {
		a.StartSeq = 1
	}
	if a.StartHash == "" {
		a.StartHash = GenesisHash
	}
	return a
}

// Head returns the head implied by an empty chain that starts at the anchor.
// After a full purge this is last_seq/last_hash, which lets `VerifyChainHead`
// distinguish an intentionally empty chain from a deleted tail.
func (a ChainAnchor) Head() ChainHead {
	a = a.Normalize()
	return ChainHead{LastSeq: a.StartSeq - 1, LastHash: a.StartHash}
}

// ChainHeadOf returns the head implied by events in chain order. An empty slice
// cannot say where the chain starts, so it returns genesis; use
// VerifyChainHead to compare a purged, empty chain with its anchor and head.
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

// VerifyChain verifies records in chain_seq order starting at anchor. It
// returns the first break or nil when the chain is internally contiguous and
// every hash matches. Pass GenesisAnchor for a chain that has never been
// purged.
func VerifyChain(events []Event, anchor ChainAnchor) *Issue {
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
	return VerifyRecords(records, anchor)
}

// VerifyChainHead verifies the chain from anchor and then compares its tail
// with head. Use this whenever the caller has independently stored anchors such
// as audit_chain.start_* and audit_chain.last_* or an export manifest. An empty
// chain is compared using the head implied by anchor, so a fully purged chain
// verifies without being mistaken for a deleted tail.
func VerifyChainHead(events []Event, anchor ChainAnchor, head ChainHead) *Issue {
	anchor = anchor.Normalize()
	if issue := VerifyChain(events, anchor); issue != nil {
		return issue
	}
	got := anchor.Head()
	if len(events) > 0 {
		got = ChainHeadOf(events)
	}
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
// path and the JSONL envelope path. The first record must be anchor.StartSeq
// and link to anchor.StartHash; an empty record set always verifies, so a
// fully purged chain is not a break.
func VerifyRecords(records []ChainedRecord, anchor ChainAnchor) *Issue {
	anchor = anchor.Normalize()
	if !validHash(anchor.StartHash) {
		return &Issue{
			Index:    0,
			ChainSeq: anchor.StartSeq,
			EventID:  "chain-anchor",
			Kind:     BreakPrevHash,
			Reason:   fmt.Sprintf("anchor start_hash %q is not 64 lowercase hex characters", anchor.StartHash),
		}
	}
	prev := anchor.StartHash
	wantSeq := anchor.StartSeq
	for index, record := range records {
		if record.ChainSeq != wantSeq {
			return &Issue{
				Index:    index,
				ChainSeq: record.ChainSeq,
				EventID:  record.EventID,
				Kind:     BreakSequence,
				Reason:   fmt.Sprintf("chain_seq is %d, want %d (missing, reordered or purged record)", record.ChainSeq, wantSeq),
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
		wantSeq++
	}
	return nil
}

// validHash reports whether value is a lowercase hex SHA-256 digest.
func validHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	if strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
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

// VerifyEnvelopes verifies chain order/hashes starting at anchor and, when
// present, each batch's canonical bytes, batch_hash and device signature.
// publicKeyPEM is the enrolled device key used for the batch signature; without
// it a batch that carries a signature is reported as a missing-key break rather
// than silently accepted.
func VerifyEnvelopes(envelopes []Envelope, anchor ChainAnchor, publicKeyPEM string) *Issue {
	anchor = anchor.Normalize()
	if !validHash(anchor.StartHash) {
		return &Issue{
			Index:    0,
			ChainSeq: anchor.StartSeq,
			EventID:  "chain-anchor",
			Kind:     BreakPrevHash,
			Reason:   fmt.Sprintf("anchor start_hash %q is not 64 lowercase hex characters", anchor.StartHash),
		}
	}
	prev := anchor.StartHash
	wantSeq := anchor.StartSeq
	for index, envelope := range envelopes {
		eventID := envelopeEventID(envelope.Event)
		if envelope.ChainSeq != wantSeq {
			return &Issue{
				Index:    index,
				ChainSeq: envelope.ChainSeq,
				EventID:  eventID,
				Kind:     BreakSequence,
				Reason:   fmt.Sprintf("chain_seq is %d, want %d (missing, reordered or purged record)", envelope.ChainSeq, wantSeq),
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
		wantSeq++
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
