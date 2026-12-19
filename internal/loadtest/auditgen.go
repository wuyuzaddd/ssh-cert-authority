package loadtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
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

	targetUUIDs     [1000]string
	targetHostnames [1000]string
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
	builder := &AuditBatchBuilder{identity: identity, nonce: n}
	for i := 0; i < 1000; i++ {
		builder.targetUUIDs[i] = scopedUUID(n[:], "audit-target", 0, uint64(i))
		var hostBuf [24]byte
		host := append(hostBuf[:0], "load-target-"...)
		host = appendPadded4(host, i)
		builder.targetHostnames[i] = string(host)
	}
	return builder, nil
}

func appendPadded4(dst []byte, value int) []byte {
	if value < 10 {
		dst = append(dst, '0', '0', '0')
	} else if value < 100 {
		dst = append(dst, '0', '0')
	} else if value < 1000 {
		dst = append(dst, '0')
	}
	return strconv.AppendInt(dst, int64(value), 10)
}

// Build constructs one signed batch with size unique events at timestamp now.
// The canonical payload is assembled directly in RFC 8785 key order instead of
// allocating a generic map per event and re-canonicalizing the whole batch;
// the resulting bytes, hashes and signature are identical to the map path.
func (b *AuditBatchBuilder) Build(batchSeq uint64, size int, now time.Time) (*AuditBatchPayload, error) {
	if size < 1 || size > audit.MaxAuditBatchEvents {
		return nil, fmt.Errorf("audit batch size %d must be between 1 and %d", size, audit.MaxAuditBatchEvents)
	}
	if b == nil || b.identity == nil {
		return nil, errors.New("audit batch builder is not initialized")
	}
	at := now.UTC().Format(time.RFC3339Nano)
	batchID := scopedUUID(b.nonce[:], "audit-batch", batchSeq, 0)
	in := b.identity.UUID
	subjectUUID := b.identity.SubjectUUID
	subjectAccount := b.identity.SubjectAccount
	eventIDs := make([]string, size)
	buf := make([]byte, 0, 64+size*560)
	buf = append(buf, `{"batch_id":`...)
	buf = appendJSONString(buf, batchID)
	buf = append(buf, `,"device_uuid":`...)
	buf = appendJSONString(buf, in)
	buf = append(buf, `,"events":[`...)
	for i := 0; i < size; i++ {
		if i > 0 {
			buf = append(buf, ',')
		}
		id := scopedUUID(b.nonce[:], "audit-event", batchSeq, uint64(i))
		eventIDs[i] = id
		requestID := scopedUUID(b.nonce[:], "audit-request", batchSeq, uint64(i))
		targetUUID := b.targetUUIDs[i%1000]
		targetHostname := b.targetHostnames[i%1000]
		buf = append(buf, `{"App_Context":"ssh","App_Context_Source":"DECLARED","ConnectionMode":"DIRECT","EventID":`...)
		buf = appendJSONString(buf, id)
		buf = append(buf, `,"EventTime":`...)
		buf = appendJSONString(buf, at)
		buf = append(buf, `,"EventType":"REQUEST_RECEIVED","Initiator_Hostname":"load-audit-node","Initiator_IP":"10.20.0.10","Initiator_Platform":"LINUX","Initiator_UUID":`...)
		buf = appendJSONString(buf, in)
		buf = append(buf, `,"Principals":["alice"],"RecordedAt":`...)
		buf = appendJSONString(buf, at)
		buf = append(buf, `,"RequestID":`...)
		buf = appendJSONString(buf, requestID)
		buf = append(buf, `,"Request_Origin":"CLI","SchemaVersion":"1.0","Subject_Account":`...)
		buf = appendJSONString(buf, subjectAccount)
		buf = append(buf, `,"Subject_Type":"HUMAN","Subject_UUID":`...)
		buf = appendJSONString(buf, subjectUUID)
		buf = append(buf, `,"TTL_Seconds":300,"Target_Hostname":`...)
		buf = appendJSONString(buf, targetHostname)
		buf = append(buf, `,"Target_IP":"10.30.0.20","Target_UUID":`...)
		buf = appendJSONString(buf, targetUUID)
		buf = append(buf, '}')
	}
	buf = append(buf, `],"sent_at":`...)
	buf = appendJSONString(buf, at)
	buf = append(buf, '}')
	canonical := append([]byte(nil), buf...)
	hash := audit.SHA256Hex(canonical)
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(b.identity.PrivateKey, canonical))
	buf = buf[:len(buf)-1]
	buf = append(buf, `,"signature":{"algorithm":"ED25519","batch_hash":`...)
	buf = appendJSONString(buf, hash)
	buf = append(buf, `,"key_id":`...)
	buf = appendJSONString(buf, in)
	buf = append(buf, `,"signature":`...)
	buf = appendJSONString(buf, signature)
	buf = append(buf, `,"signed_at":`...)
	buf = appendJSONString(buf, at)
	buf = append(buf, `}}`...)
	return &AuditBatchPayload{
		BatchID:   batchID,
		EventIDs:  eventIDs,
		Body:      buf,
		BatchHash: hash,
	}, nil
}

func appendJSONString(dst []byte, value string) []byte {
	dst = append(dst, '"')
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\b':
			dst = append(dst, `\b`...)
		case '\f':
			dst = append(dst, `\f`...)
		case '\n':
			dst = append(dst, `\n`...)
		case '\r':
			dst = append(dst, `\r`...)
		case '\t':
			dst = append(dst, `\t`...)
		default:
			if c < 0x20 {
				const hexDigits = "0123456789abcdef"
				dst = append(dst, `\u00`...)
				dst = append(dst, hexDigits[c>>4], hexDigits[c&0x0f])
			} else {
				dst = append(dst, c)
			}
		}
	}
	return append(dst, '"')
}

func scopedUUID(nonce []byte, namespace string, a, b uint64) string {
	var tail [16]byte
	binary.BigEndian.PutUint64(tail[:8], a)
	binary.BigEndian.PutUint64(tail[8:], b)
	total := len(nonce) + 1 + len(namespace) + 1 + len(tail)
	var stack [192]byte
	var input []byte
	if total <= len(stack) {
		input = stack[:0]
	} else {
		input = make([]byte, 0, total)
	}
	input = append(input, nonce...)
	input = append(input, 0)
	input = append(input, namespace...)
	input = append(input, 0)
	input = append(input, tail[:]...)
	sum := sha256.Sum256(input)
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return formatUUID(u)
}

func formatUUID(u [16]byte) string {
	const hexDigits = "0123456789abcdef"
	var out [36]byte
	j := 0
	for i, b := range u {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[j] = '-'
			j++
		}
		out[j] = hexDigits[b>>4]
		out[j+1] = hexDigits[b&0x0f]
		j += 2
	}
	return string(out[:])
}
