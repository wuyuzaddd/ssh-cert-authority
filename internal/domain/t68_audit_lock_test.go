package domain_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T68: IngestBatch must take the audit_batch advisory lock on the UUID value,
// not on the signed text. Otherwise two spellings of one batch_id use separate
// locks and can race into a database constraint error instead of a 422.
func TestIngestBatchLocksOnUUIDValueNotText(t *testing.T) {
	ctx := context.Background()
	recorder := &t68LockRecorder{}
	repo := &t68RecordingRepo{Repository: memory.New(), recorder: recorder}
	service := domain.NewAuditService(repo)

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                "D0000000-0000-4000-8000-000000000068",
		SigningPublicKeyPEM: t68PEM(t, public),
	}
	const (
		upperBatch = "B6800000-0000-4000-8000-000000000002"
		lowerBatch = "b6800000-0000-4000-8000-000000000002"
		eventID    = "E6800000-0000-4000-8000-000000000002"
	)

	first := t68ParsedBatch(t, private, device.UUID, upperBatch, eventID)
	if _, err := service.IngestBatch(ctx, device, first); err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	second := t68ParsedBatch(t, private, device.UUID, lowerBatch,
		"E6800000-0000-4000-8000-000000000003")
	if _, err := service.IngestBatch(ctx, device, second); !errors.Is(err, domain.ErrAuditBatchConflict) {
		t.Fatalf("second ingest = %v, want ErrAuditBatchConflict", err)
	}

	keys := recorder.snapshot()
	if len(keys) != 2 {
		t.Fatalf("LockIdempotency calls = %d, want 2", len(keys))
	}
	if keys[0] != keys[1] {
		t.Fatalf("batch lock keys differ by casing: %x != %x", keys[0], keys[1])
	}
	want := audit.UUIDValueKey(upperBatch)
	if keys[0] != want {
		t.Fatalf("batch lock key = %x, want audit.UUIDValueKey(%s)", keys[0], upperBatch)
	}
}

type t68LockRecorder struct {
	mu   sync.Mutex
	keys []string
}

func (r *t68LockRecorder) add(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, key)
}

func (r *t68LockRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.keys...)
}

// t68RecordingRepo wraps a repository and records the audit_batch lock key used
// inside the transaction. WithTx must wrap the transaction repository too, or
// the callback would bypass the recorder.
type t68RecordingRepo struct {
	domain.Repository
	recorder *t68LockRecorder
}

func (r *t68RecordingRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(repo domain.Repository) error {
		return fn(&t68RecordingRepo{Repository: repo, recorder: r.recorder})
	})
}

func (r *t68RecordingRepo) LockIdempotency(ctx context.Context, scope, key string) error {
	if scope == "audit_batch" {
		r.recorder.add(key)
	}
	return r.Repository.LockIdempotency(ctx, scope, key)
}

func t68ParsedBatch(t *testing.T, private ed25519.PrivateKey, deviceUUID, batchID, eventID string) *audit.ParsedBatch {
	t.Helper()
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     at.Format(time.RFC3339Nano),
		"events":      []any{map[string]any{"EventID": eventID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestID := "76800000-0000-4000-8000-000000000002"
	return &audit.ParsedBatch{
		BatchID:    batchID,
		DeviceUUID: deviceUUID,
		SentAt:     at,
		Events: []audit.ParsedEvent{{
			EventID:    eventID,
			RequestID:  requestID,
			EventType:  audit.EventTypeRequestReceived,
			EventTime:  at,
			RecordedAt: at.Add(time.Second),
			Payload:    []byte(fmt.Sprintf(`{"EventID":%q,"RequestID":%q}`, eventID, requestID)),
		}},
		Signature: audit.BatchSignature{
			Algorithm: "ED25519",
			KeyID:     deviceUUID,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			SignedAt:  at.Format(time.RFC3339Nano),
			BatchHash: audit.SHA256Hex(canonical),
		},
		CanonicalBytes: canonical,
		BatchHash:      audit.SHA256Hex(canonical),
	}
}

func t68PEM(t *testing.T, public ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
