package loadtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// AuditBatchPayload is one generated, device-signed POST /v1/audit/events body.
type AuditBatchPayload struct {
	BatchID   string
	EventIDs  []string
	Body      []byte
	BatchHash string
}

// AuditBatchBuilder deterministically creates unique signed audit batches for
// one device. The nonce namespaces IDs for a run so retries/replays from a
// previous run never collide.
type AuditBatchBuilder struct {
	identity *DeviceIdentity
	nonce    [8]byte
}

// NewAuditBatchBuilder prepares a builder for deviceIndex. If nonce is nil or
// short, random bytes fill the remainder.
func NewAuditBatchBuilder(dataset *Dataset, deviceIndex int, nonce []byte) (*AuditBatchBuilder, error) {
	identity, err := dataset.DeviceIdentity(deviceIndex)
	if err != nil {
		return nil, err
	}
	var n [8]byte
	if len(nonce) == 0 {
		if _, err := rand.Read(n[:]); err != nil {
			return nil, fmt.Errorf("generate audit batch nonce: %w", err)
		}
	} else {
		sum := sha256.Sum256(nonce)
		copy(n[:], sum[:8])
	}
	return &AuditBatchBuilder{identity: identity, nonce: n}, nil
}

// Build constructs one signed batch with size unique events at timestamp now.
func (b *AuditBatchBuilder) Build(batchSeq uint64, size int, now time.Time) (*AuditBatchPayload, error) {
	if size < 1 || size > audit.MaxAuditBatchEvents {
		return nil, fmt.Errorf("audit batch size %d must be between 1 and %d", size, audit.MaxAuditBatchEvents)
	}
	if b == nil || b.identity == nil {
		return nil, errors.New("audit batch builder is not initialized")
	}
	at := now.UTC().Format(time.RFC3339Nano)
	batchID := scopedUUID(b.nonce[:], "audit-batch", batchSeq, 0)
	eventID := b.identity.UUID
	subjectUUID := b.identity.SubjectUUID
	subjectAccount := b.identity.SubjectAccount
	eventIDs := make([]string, size)
	events := make([]any, size)
	for i := 0; i < size; i++ {
		id := scopedUUID(b.nonce[:], "audit-event", batchSeq, uint64(i))
		eventIDs[i] = id
		requestID := scopedUUID(b.nonce[:], "audit-request", batchSeq, uint64(i))
		events[i] = map[string]any{
			"SchemaVersion":      "1.0",
			"EventID":            id,
			"RequestID":          requestID,
			"EventType":          "REQUEST_RECEIVED",
			"EventTime":          at,
			"RecordedAt":         at,
			"ConnectionMode":     "DIRECT",
			"Subject_UUID":       subjectUUID,
			"Subject_Account":    subjectAccount,
			"Subject_Type":       "HUMAN",
			"Initiator_UUID":     eventID,
			"Initiator_Hostname": "load-audit-node",
			"Initiator_IP":       "10.20.0.10",
			"Initiator_Platform": "LINUX",
			"Target_UUID":        scopedUUID(b.nonce[:], "audit-target", 0, uint64(i%1000)),
			"Target_Hostname":    fmt.Sprintf("load-target-%04d", i%1000),
			"Target_IP":          "10.30.0.20",
			"App_Context":        "ssh",
			"App_Context_Source": "DECLARED",
			"Principals":         []string{"alice"},
			"TTL_Seconds":        300,
			"Request_Origin":     "CLI",
		}
	}
	payload := map[string]any{
		"batch_id":    batchID,
		"device_uuid": b.identity.UUID,
		"sent_at":     at,
		"events":      events,
	}
	canonical, err := audit.CanonicalizeValue(payload)
	if err != nil {
		return nil, fmt.Errorf("canonicalize audit batch: %w", err)
	}
	hash := audit.SHA256Hex(canonical)
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(b.identity.PrivateKey, canonical))
	bodyMap := map[string]any{
		"batch_id":    batchID,
		"device_uuid": b.identity.UUID,
		"sent_at":     at,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     b.identity.UUID,
			"signature":  signature,
			"signed_at":  at,
			"batch_hash": hash,
		},
	}
	body, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, fmt.Errorf("encode audit batch: %w", err)
	}
	return &AuditBatchPayload{
		BatchID:   batchID,
		EventIDs:  eventIDs,
		Body:      body,
		BatchHash: hash,
	}, nil
}

func scopedUUID(nonce []byte, namespace string, a, b uint64) string {
	h := sha256.New()
	h.Write(nonce)
	h.Write([]byte{0})
	h.Write([]byte(namespace))
	h.Write([]byte{0})
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], a)
	binary.BigEndian.PutUint64(buf[8:], b)
	h.Write(buf[:])
	sum := h.Sum(nil)
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return formatUUID(u)
}

func formatUUID(u [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
