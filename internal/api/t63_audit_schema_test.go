package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T63: every AuditEvent in a batch is validated against the full frozen
// schemas/audit-event.schema.json before anything is written. A schema failure
// is a 400 VALIDATION_FAILED and leaves no event and no audit_batches row.
func TestAuditEventsSchemaInvalidEventsReturn400(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(event map[string]any)
	}{
		{name: "missing required field", mutate: func(event map[string]any) { delete(event, "Target_IP") }},
		{name: "unknown property", mutate: func(event map[string]any) { event["NotAContractField"] = "x" }},
		{name: "empty required hostname", mutate: func(event map[string]any) { event["Initiator_Hostname"] = "" }},
		{name: "invalid IP", mutate: func(event map[string]any) { event["Initiator_IP"] = "10.0.0.300" }},
		{name: "invalid UUID version", mutate: func(event map[string]any) { event["EventID"] = "10000000-0000-0000-8000-000000000001" }},
		{name: "invalid enum", mutate: func(event map[string]any) { event["EventType"] = "REQUEST_DONE" }},
		{name: "invalid app context pattern", mutate: func(event map[string]any) { event["App_Context"] = "VSCode" }},
		{name: "invalid principal", mutate: func(event map[string]any) { event["Principals"] = []any{"alice,deploy"} }},
		{name: "duplicate principals", mutate: func(event map[string]any) { event["Principals"] = []any{"alice", "alice"} }},
		{name: "TTL out of range", mutate: func(event map[string]any) { event["TTL_Seconds"] = 59 }},
		{name: "boolean is a string", mutate: func(event map[string]any) { event["Remembered_Authorization"] = "yes" }},
		{name: "invalid routing denial reason", mutate: func(event map[string]any) { event["Routing_Denial_Reason"] = "not a code" }},
		{name: "invalid certificate serial", mutate: func(event map[string]any) { event["Certificate_Serial"] = "12ab" }},
		{name: "invalid fingerprint", mutate: func(event map[string]any) { event["PublicKey_Fingerprint_SHA256"] = "SHA256:short" }},
		{name: "invalid timestamp", mutate: func(event map[string]any) { event["RecordedAt"] = "2026-12-12 12:00:00" }},
		{name: "invalid attestation", mutate: func(event map[string]any) {
			event["Attestation"] = map[string]any{"signer": "FORWARDER"}
		}},
	}

	docs := loadContractDocs(t)
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := t58Event(0, 300)
			tc.mutate(event)
			body := signer.batch(t, t58Batch1, []map[string]any{event})
			rec := h.post(t, signer, body, idempotencyKeyFor(index))
			// The 400 must be a documented, contract-shaped problem response.
			assertContractResponse(t, docs, http.MethodPost, "/v1/audit/events",
				rec.Result(), rec.Body.Bytes(), http.StatusBadRequest)
			requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusBadRequest, "VALIDATION_FAILED")

			if len(h.store.Events()) != 0 {
				t.Fatalf("schema-invalid batch wrote %d audit events", len(h.store.Events()))
			}
			if _, err := h.store.GetAuditBatch(context.Background(), t58Batch1); !errors.Is(err, domain.ErrAuditBatchNotFound) {
				t.Fatalf("schema-invalid batch wrote an audit_batches row: %v", err)
			}
		})
	}
}

// T64: an already stored event_id in a different batch is a whole-batch 422,
// even when the normalized event payload is identical. Only the same batch_id
// with the same canonical bytes is a 202 replay.
func TestAuditEventsExactDuplicateAcrossBatchesIs422(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	event := t58Event(0, 300)

	if rec := h.post(t, signer, signer.batch(t, t58Batch1, []map[string]any{event}), "t63-audit-dup-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("first status = %d: %s", rec.Code, rec.Body.String())
	}

	// Same event content plus different server-owned chain metadata in a new
	// batch: the event_id is already stored, so the batch conflicts.
	duplicate := t63CloneEvent(event)
	duplicate["Record_Hash"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	duplicate["Prev_Record_Hash"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	rec := h.post(t, signer, signer.batch(t, t58Batch2, []map[string]any{duplicate}), "t63-audit-dup-0002")
	assertContractResponse(t, loadContractDocs(t), http.MethodPost, "/v1/audit/events",
		rec.Result(), rec.Body.Bytes(), http.StatusUnprocessableEntity)
	requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT")

	if len(h.store.Events()) != 1 {
		t.Fatalf("duplicate batch wrote %d events, want 1", len(h.store.Events()))
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch2); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("duplicate batch wrote an audit_batches row: %v", err)
	}
}

// T63: the same event_id with a different payload is a whole-batch 422. Events
// before the conflict in the batch must not be written and the audit_batches
// row must never be inserted.
func TestAuditEventsEventConflictAbortsWholeBatch(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)

	if rec := h.post(t, signer, signer.batch(t, t58Batch1, []map[string]any{t58Event(0, 300)}), "t63-audit-conflict-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("seed status = %d: %s", rec.Code, rec.Body.String())
	}

	conflicting := t58Event(0, 301) // same EventID, different TTL/payload
	body := signer.batch(t, t58Batch2, []map[string]any{t58Event(1, 300), conflicting})
	rec := h.post(t, signer, body, "t63-audit-conflict-0002")
	assertContractResponse(t, loadContractDocs(t), http.MethodPost, "/v1/audit/events",
		rec.Result(), rec.Body.Bytes(), http.StatusUnprocessableEntity)
	requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT")

	if len(h.store.Events()) != 1 {
		t.Fatalf("conflicting batch wrote events: %d accepted, want 1 seeded", len(h.store.Events()))
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch2); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("conflicting batch wrote an audit_batches row: %v", err)
	}
}

// T63: the same event_id uploaded by a different device is an overall conflict.
func TestAuditEventsEventConflictAcrossDevicesIs422(t *testing.T) {
	first := newT58Signer(t, t58Device1)
	second := newT58Signer(t, t58Device2)
	h := newT58Harness(t, first, second)
	event := t58Event(0, 300)

	if rec := h.post(t, first, first.batch(t, t58Batch1, []map[string]any{event}), "t63-audit-device-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("seed status = %d: %s", rec.Code, rec.Body.String())
	}

	rec := h.post(t, second, second.batch(t, t58Batch2, []map[string]any{event}), "t63-audit-device-0002")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-device duplicate status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 1 {
		t.Fatalf("cross-device conflict wrote events: %d", len(h.store.Events()))
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch2); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("cross-device conflict wrote an audit_batches row: %v", err)
	}
}

// T64: a repeated event_id inside one batch is an overall conflict, whether the
// second occurrence is identical or different. Every event is classified before
// the first write.
func TestAuditEventsInBatchDuplicateEventIDsAre422BeforeWrite(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)

	exact := t58Event(0, 300)
	rec := h.post(t, signer, signer.batch(t, t58Batch1, []map[string]any{exact, t63CloneEvent(exact)}), "t63-audit-inbatch-0001")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("in-batch duplicate status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 0 {
		t.Fatalf("in-batch duplicate wrote %d events", len(h.store.Events()))
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch1); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("in-batch duplicate wrote an audit_batches row: %v", err)
	}

	// Same event_id twice inside one batch with different payloads: the batch is
	// rejected before the first occurrence is appended.
	rec = h.post(t, signer, signer.batch(t, t58Batch2, []map[string]any{t58Event(5, 300), t58Event(5, 301)}), "t63-audit-inbatch-0002")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("in-batch conflict status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != 0 {
		t.Fatalf("in-batch conflict wrote events: %d", len(h.store.Events()))
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch2); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("in-batch conflict wrote an audit_batches row: %v", err)
	}
}

func idempotencyKeyFor(index int) string {
	return fmt.Sprintf("t63-audit-schema-%02d", index)
}

func t63CloneEvent(event map[string]any) map[string]any {
	encoded, err := json.Marshal(event)
	if err != nil {
		panic(err)
	}
	var clone map[string]any
	if err := json.Unmarshal(encoded, &clone); err != nil {
		panic(err)
	}
	return clone
}
