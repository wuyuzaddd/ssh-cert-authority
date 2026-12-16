package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	t58Device1 = "d0000000-0000-4000-8000-000000000001"
	t58Device2 = "d0000000-0000-4000-8000-000000000002"
	t58Batch1  = "b0000000-0000-4000-8000-000000000001"
	t58Batch2  = "b0000000-0000-4000-8000-000000000002"
	t58Batch3  = "b0000000-0000-4000-8000-000000000003"
)

type t58Signer struct {
	deviceUUID string
	public     ed25519.PublicKey
	private    ed25519.PrivateKey
}

func newT58Signer(t *testing.T, deviceUUID string) t58Signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return t58Signer{deviceUUID: deviceUUID, public: public, private: private}
}

func (s t58Signer) device(t *testing.T) *domain.Device {
	return &domain.Device{
		UUID:                s.deviceUUID,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SigningPublicKeyPEM: t58PublicKeyPEM(t, s.public),
	}
}

func t58PublicKeyPEM(t *testing.T, public ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func t58Event(index int, ttl int) map[string]any {
	at := time.Date(2026, 12, 12, 12, 0, index, 0, time.UTC).Format(time.RFC3339Nano)
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("e0000000-0000-4000-8000-%012d", index+1),
		"RequestID":          fmt.Sprintf("70000000-0000-4000-8000-%012d", index+1),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at,
		"RecordedAt":         at,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "a0000000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "c0000000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "cli-alice",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        "80000000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        ttl,
		"Request_Origin":     "CLI",
	}
}

func (s t58Signer) batch(t *testing.T, batchID string, events []map[string]any) []byte {
	t.Helper()
	at := "2026-12-12T12:00:00Z"
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	payload := map[string]any{
		"batch_id":    batchID,
		"device_uuid": s.deviceUUID,
		"sent_at":     at,
		"events":      eventValues,
	}
	canonical, err := audit.CanonicalizeValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": s.deviceUUID,
		"sent_at":     at,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     s.deviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(s.private, canonical)),
			"signed_at":  at,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

type t58Harness struct {
	handler  http.Handler
	store    *memory.Store
	signers  map[string]t58Signer
	devices  *fakeDevices
	auditSvc *domain.AuditService
}

func newT58Harness(t *testing.T, signers ...t58Signer) *t58Harness {
	t.Helper()
	store := memory.New()
	devices := &fakeDevices{byUUID: map[string]*domain.Device{}}
	byUUID := map[string]t58Signer{}
	for _, signer := range signers {
		devices.byUUID[signer.deviceUUID] = signer.device(t)
		byUUID[signer.deviceUUID] = signer
	}
	auditSvc := domain.NewAuditService(store)
	handler := NewHandlerWithAll(nil, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{
		Service: auditSvc,
		Devices: devices,
	}, BreakGlassOptions{})
	return &t58Harness{handler: handler, store: store, signers: byUUID, devices: devices, auditSvc: auditSvc}
}

func (h *t58Harness) post(t *testing.T, signer t58Signer, body []byte, idempotencyKey string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer dev:"+signer.deviceUUID)
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func TestAuditEventsRequiresDeviceAndIdempotencyKey(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	body := signer.batch(t, t58Batch1, []map[string]any{t58Event(0, 300)})

	req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}

	rec = h.post(t, signer, body, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key status = %d, want 400", rec.Code)
	}
}

func TestAuditEventsRejectsTooManyEventsWith413(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	events := make([]map[string]any, 0, 501)
	for i := 0; i < 501; i++ {
		events = append(events, t58Event(i, 300))
	}
	body := signer.batch(t, t58Batch1, events)
	rec := h.post(t, signer, body, "audit-batch-0001")
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 0 {
		t.Fatal("oversized batch wrote audit events")
	}
}

func TestAuditEventsRejectsMalformedAndSchemaInvalidBodies(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)

	rec := h.post(t, signer, []byte(`{"batch_id":`), "audit-batch-0001")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed status = %d, want 400", rec.Code)
	}

	invalid := t58Event(0, 300)
	delete(invalid, "Target_IP")
	body := signer.batch(t, t58Batch1, []map[string]any{invalid})
	rec = h.post(t, signer, body, "audit-batch-0002")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("schema status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 0 {
		t.Fatal("invalid batch wrote audit events")
	}
}

func TestAuditEventsAcceptsSignedBatchAndReplaysStoredReceipt(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	body := signer.batch(t, t58Batch1, []map[string]any{t58Event(0, 300), t58Event(1, 300)})

	rec := h.post(t, signer, body, "audit-batch-0001")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var receipt auditReceiptBody
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 2 || receipt.Duplicates != 0 || len(receipt.Rejected) != 0 {
		t.Fatalf("receipt = %+v", receipt)
	}
	if len(h.store.Events()) != 2 {
		t.Fatalf("stored events = %d, want 2", len(h.store.Events()))
	}

	replay := h.post(t, signer, body, "audit-batch-0001")
	if replay.Code != http.StatusAccepted {
		t.Fatalf("replay status = %d, want 202", replay.Code)
	}
	if err := json.Unmarshal(replay.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 2 {
		t.Fatalf("replay receipt = %+v, want original accepted=2", receipt)
	}
	if len(h.store.Events()) != 2 {
		t.Fatalf("replay wrote duplicate events: %d", len(h.store.Events()))
	}
}

type auditReceiptBody struct {
	BatchID    string `json:"batch_id"`
	Accepted   int    `json:"accepted"`
	Duplicates int    `json:"duplicates"`
	Rejected   []struct {
		EventID string `json:"event_id"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"rejected"`
}

func TestAuditEventsRejectsCrossDeviceAndBadSignature(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	events := []map[string]any{t58Event(0, 300)}

	cross := signer.batch(t, t58Batch1, events)
	cross = []byte(strings.Replace(string(cross), `"device_uuid":"`+t58Device1+`"`, `"device_uuid":"`+t58Device2+`"`, 1))
	rec := h.post(t, signer, cross, "audit-batch-0001")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-device status = %d, want 422: %s", rec.Code, rec.Body.String())
	}

	bad := signer.batch(t, t58Batch2, events)
	var object map[string]any
	if err := json.Unmarshal(bad, &object); err != nil {
		t.Fatal(err)
	}
	signature := object["signature"].(map[string]any)
	signature["signature"] = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	bad, _ = json.Marshal(object)
	rec = h.post(t, signer, bad, "audit-batch-0002")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad-signature status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 0 {
		t.Fatal("rejected batch wrote audit events")
	}
}

func TestAuditEventsSameBatchDifferentHashConflicts(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)

	first := signer.batch(t, t58Batch1, []map[string]any{t58Event(0, 300)})
	if rec := h.post(t, signer, first, "audit-batch-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("first status = %d: %s", rec.Code, rec.Body.String())
	}
	second := signer.batch(t, t58Batch1, []map[string]any{t58Event(0, 301)})
	rec := h.post(t, signer, second, "audit-batch-0001")
	// T63: the audit endpoint documents 422 (never 409) for semantic conflicts.
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("different-hash status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 1 {
		t.Fatalf("conflicting batch changed event count = %d", len(h.store.Events()))
	}
}

// T64: only the exact same batch_id plus canonical bytes is a replay. A new
// batch that reuses an already stored event_id is a whole-batch 422, even when
// the event content is identical.
func TestAuditEventsDuplicateEventAcrossBatchesConflicts(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	event := t58Event(0, 300)

	if rec := h.post(t, signer, signer.batch(t, t58Batch1, []map[string]any{event}), "audit-batch-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("first status = %d: %s", rec.Code, rec.Body.String())
	}
	rec := h.post(t, signer, signer.batch(t, t58Batch2, []map[string]any{event}), "audit-batch-0002")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("second status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT")
	if len(h.store.Events()) != 1 {
		t.Fatalf("duplicate event wrote another row: %d", len(h.store.Events()))
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch2); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("duplicate batch wrote an audit_batches row: %v", err)
	}
}

func TestAuditEventsSameEventDifferentPayloadOrDeviceConflicts(t *testing.T) {
	first := newT58Signer(t, t58Device1)
	second := newT58Signer(t, t58Device2)
	h := newT58Harness(t, first, second)

	if rec := h.post(t, first, first.batch(t, t58Batch1, []map[string]any{t58Event(0, 300)}), "audit-batch-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("seed status = %d: %s", rec.Code, rec.Body.String())
	}

	// T63: the same event_id with a different payload is a whole-batch 422, not
	// a per-event receipt rejection.
	differentPayload := h.post(t, first,
		first.batch(t, t58Batch2, []map[string]any{t58Event(0, 301)}), "audit-batch-0002")
	if differentPayload.Code != http.StatusUnprocessableEntity {
		t.Fatalf("different-payload status = %d, want 422: %s", differentPayload.Code, differentPayload.Body.String())
	}

	// T63: the same event_id uploaded by another device conflicts as well.
	differentDevice := h.post(t, second,
		second.batch(t, t58Batch3, []map[string]any{t58Event(0, 300)}), "audit-batch-0003")
	if differentDevice.Code != http.StatusUnprocessableEntity {
		t.Fatalf("different-device status = %d, want 422: %s", differentDevice.Code, differentDevice.Body.String())
	}

	if len(h.store.Events()) != 1 {
		t.Fatalf("conflicting events wrote rows: %d", len(h.store.Events()))
	}
}
