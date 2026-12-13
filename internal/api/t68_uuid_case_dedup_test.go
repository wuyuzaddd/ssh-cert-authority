package api

import (
	"net/http"
	"strings"
	"testing"
)

// T68: the memory repository must compare audit identities by UUID value, not
// text. A batch that repeats one event_id with different casing is still a
// duplicate event and must reject the whole batch.
func TestAuditEventsRejectsInBatchUUIDCaseDuplicate(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)

	lower := t58Event(0, 300)
	upper := t58Event(1, 300)
	upper["EventID"] = strings.ToUpper(lower["EventID"].(string))
	body := signer.batch(t, t58Batch1, []map[string]any{lower, upper})
	rec := h.post(t, signer, body, "audit-t68-in-batch-case")

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	if events := h.store.Events(); len(events) != 0 {
		t.Fatalf("duplicate event_id by UUID value wrote %d events", len(events))
	}
}

// T68: a later batch that reuses an event_id with different casing must hit the
// stored hot row (or tombstone) by UUID value and conflict, not append a second
// chain record.
func TestAuditEventsRejectsCrossBatchUUIDCaseDuplicate(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)

	lower := t58Event(0, 300)
	first := signer.batch(t, t58Batch1, []map[string]any{lower})
	if rec := h.post(t, signer, first, "audit-t68-cross-batch-first"); rec.Code != http.StatusAccepted {
		t.Fatalf("first status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}

	upperEvent := t58Event(0, 300)
	upperEvent["EventID"] = strings.ToUpper(lower["EventID"].(string))
	second := signer.batch(t, t58Batch2, []map[string]any{upperEvent})
	rec := h.post(t, signer, second, "audit-t68-cross-batch-second")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("second status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	if events := h.store.Events(); len(events) != 1 {
		t.Fatalf("cross-batch casing duplicate wrote %d events, want the original 1", len(events))
	}
	if _, _, err := h.store.GetAuditEvent(t.Context(), strings.ToUpper(lower["EventID"].(string))); err != nil {
		t.Fatalf("uppercase lookup of a stored lowercase event_id: %v", err)
	}
}
