package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func t135ActivationEvent(index int, result, eventTime, recordedAt string) map[string]any {
	event := t58Event(index, 300)
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = result
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	event["Request_Origin"] = "BREAK_GLASS"
	event["EventTime"] = eventTime
	event["RecordedAt"] = recordedAt
	switch result {
	case "SUCCEEDED":
		event["Reauthenticated"] = true
		event["Explicit_Confirmed"] = true
		event["Reauth_Method"] = "WINDOWS_HELLO"
	case "FAILED":
		event["Failure_Reason"] = "Local re-authentication failed"
		event["Reauthenticated"] = false
		event["Explicit_Confirmed"] = false
	}
	return event
}

func t135CanonicalTimestamp(t *testing.T, value any) any {
	t.Helper()
	text, ok := value.(string)
	if !ok {
		return value
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return value
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}

func t135SignedBatch(t *testing.T, signer t58Signer, batchID, sentAt string, events []map[string]any) []byte {
	t.Helper()
	eventValues := make([]any, len(events))
	for i, event := range events {
		normalized := make(map[string]any, len(event))
		for key, value := range event {
			normalized[key] = value
		}
		for _, key := range []string{"EventTime", "RecordedAt"} {
			if value, ok := normalized[key]; ok {
				normalized[key] = t135CanonicalTimestamp(t, value)
			}
		}
		eventValues[i] = normalized
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": signer.deviceUUID,
		"sent_at":     t135CanonicalTimestamp(t, sentAt),
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": signer.deviceUUID,
		"sent_at":     sentAt,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     signer.deviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(signer.private, canonical)),
			"signed_at":  sentAt,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestT135AuditActivationEventsAcceptedAndReplayable(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	sentAt := "2026-12-15T06:31:00Z"
	events := []map[string]any{
		t135ActivationEvent(0, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		t135ActivationEvent(1, "FAILED", "2026-12-15T06:30:10Z", "2026-12-15T06:30:12Z"),
		t135ActivationEvent(2, "SUCCEEDED", "2024-01-01T00:00:00Z", "2026-12-15T06:30:20Z"),
	}
	body := t135SignedBatch(t, signer, t58Batch1, sentAt, events)
	rec := h.post(t, signer, body, "t135-activation-0001")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var receipt auditReceiptBody
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 3 || receipt.Duplicates != 0 || len(receipt.Rejected) != 0 {
		t.Fatalf("receipt = %+v, want accepted=3 no rejections", receipt)
	}
	stored := h.store.Events()
	if len(stored) != 3 {
		t.Fatalf("stored events = %d, want 3", len(stored))
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after activation ingest: %v", issue)
	}
	for index, event := range stored {
		if event.EventType != audit.EventTypeBreakGlassActivation {
			t.Fatalf("event %d type = %s", index, event.EventType)
		}
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatalf("ProjectEvent %d: %v", index, err)
		}
		var payload map[string]any
		if err := json.Unmarshal(projected, &payload); err != nil {
			t.Fatal(err)
		}
		commonKeys := []string{
			"Activation_Mode", "Activation_Reason", "Activation_Result",
			"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
			"Explicit_Confirmed", "Reauthenticated",
		}
		if payload["Activation_Result"] == "SUCCEEDED" {
			commonKeys = append(commonKeys, "Reauth_Method")
		} else {
			commonKeys = append(commonKeys, "Failure_Reason")
		}
		for _, key := range commonKeys {
			if _, ok := payload[key]; !ok {
				t.Fatalf("projected activation %d missing %s: %s", index, key, projected)
			}
		}
		var storedPayload map[string]any
		if err := json.Unmarshal(event.Payload, &storedPayload); err != nil {
			t.Fatal(err)
		}
		for _, key := range commonKeys {
			if _, ok := storedPayload[key]; !ok {
				t.Fatalf("stored payload %d missing %s", index, key)
			}
		}
	}
	if stored[1].Payload == nil || !strings.Contains(string(stored[1].Payload), `"Failure_Reason"`) {
		t.Fatalf("stored failed activation dropped Failure_Reason: %s", stored[1].Payload)
	}

	replay := h.post(t, signer, body, "t135-activation-0001")
	if replay.Code != http.StatusAccepted {
		t.Fatalf("replay status = %d, want 202: %s", replay.Code, replay.Body.String())
	}
	var replayReceipt auditReceiptBody
	if err := json.Unmarshal(replay.Body.Bytes(), &replayReceipt); err != nil {
		t.Fatal(err)
	}
	if replayReceipt.Accepted != 3 || len(replayReceipt.Rejected) != 0 {
		t.Fatalf("replay receipt = %+v", replayReceipt)
	}
	if len(h.store.Events()) != 3 {
		t.Fatalf("replay wrote events: %d", len(h.store.Events()))
	}
}

func TestT135AuditActivationTimeViolationsAreRejectedPerEvent(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	sentAt := "2026-12-15T06:45:00Z"
	validActivation := t135ActivationEvent(0, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z")
	eventAfterRecorded := t135ActivationEvent(1, "SUCCEEDED", "2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z")
	recordedAfterSent := t135ActivationEvent(2, "FAILED", "2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z")
	validPlain := t58Event(3, 300)
	events := []map[string]any{validActivation, eventAfterRecorded, recordedAfterSent, validPlain}
	body := t135SignedBatch(t, signer, t58Batch1, sentAt, events)

	rec := h.post(t, signer, body, "t135-activation-time-0001")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var receipt auditReceiptBody
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 2 || receipt.Duplicates != 0 || len(receipt.Rejected) != 2 {
		t.Fatalf("receipt = %+v, want accepted=2 rejected=2", receipt)
	}
	first, second := receipt.Rejected[0], receipt.Rejected[1]
	if first.EventID != eventAfterRecorded["EventID"] || first.Code != "VALIDATION_FAILED" {
		t.Fatalf("first rejection = %+v", first)
	}
	if !strings.Contains(first.Message, "EventTime") || !strings.Contains(first.Message, "RecordedAt") {
		t.Fatalf("first rejection message = %q, want EventTime/RecordedAt", first.Message)
	}
	if len(first.Message) > 512 {
		t.Fatalf("first rejection message too long: %d", len(first.Message))
	}
	if second.EventID != recordedAfterSent["EventID"] || second.Code != "VALIDATION_FAILED" {
		t.Fatalf("second rejection = %+v", second)
	}
	if !strings.Contains(second.Message, "RecordedAt") || !strings.Contains(second.Message, "sent_at") {
		t.Fatalf("second rejection message = %q, want RecordedAt/sent_at", second.Message)
	}
	if len(second.Message) > 512 {
		t.Fatalf("second rejection message too long: %d", len(second.Message))
	}

	stored := h.store.Events()
	if len(stored) != 2 {
		t.Fatalf("stored events = %d, want 2", len(stored))
	}
	gotIDs := map[string]bool{stored[0].EventID: true, stored[1].EventID: true}
	for _, want := range []any{validActivation["EventID"], validPlain["EventID"]} {
		if !gotIDs[want.(string)] {
			t.Fatalf("missing accepted event %v in %v", want, gotIDs)
		}
	}
	for _, rejected := range receipt.Rejected {
		if gotIDs[rejected.EventID] {
			t.Fatalf("rejected event %s was stored", rejected.EventID)
		}
		if _, _, err := h.store.GetAuditEvent(context.Background(), rejected.EventID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("GetAuditEvent(rejected %s) = %v, want ErrNotFound", rejected.EventID, err)
		}
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after mixed batch: %v", issue)
	}
	batch, err := h.store.GetAuditBatch(context.Background(), t58Batch1)
	if err != nil {
		t.Fatalf("GetAuditBatch: %v", err)
	}
	var storedReceipt domain.AuditBatchReceipt
	if err := json.Unmarshal(batch.Receipt, &storedReceipt); err != nil {
		t.Fatal(err)
	}
	if storedReceipt.Accepted != receipt.Accepted || len(storedReceipt.Rejected) != len(receipt.Rejected) {
		t.Fatalf("stored receipt = %+v, want %+v", storedReceipt, receipt)
	}

	head := h.store.ChainHead()
	replay := h.post(t, signer, body, "t135-activation-time-0001")
	if replay.Code != http.StatusAccepted {
		t.Fatalf("replay status = %d, want 202: %s", replay.Code, replay.Body.String())
	}
	var replayReceipt auditReceiptBody
	if err := json.Unmarshal(replay.Body.Bytes(), &replayReceipt); err != nil {
		t.Fatal(err)
	}
	if replayReceipt.Accepted != receipt.Accepted || len(replayReceipt.Rejected) != len(receipt.Rejected) ||
		replayReceipt.Rejected[0].EventID != first.EventID || replayReceipt.Rejected[1].EventID != second.EventID {
		t.Fatalf("replay receipt = %+v, want original %+v", replayReceipt, receipt)
	}
	if len(h.store.Events()) != 2 || h.store.ChainHead() != head {
		t.Fatal("replay changed stored events or chain head")
	}
}

func TestT135AuditActivationAllRejectedBatchIs202AndReplayable(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	sentAt := "2026-12-15T06:45:00Z"
	onlyEvent := t135ActivationEvent(0, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	body := t135SignedBatch(t, signer, t58Batch1, sentAt, []map[string]any{onlyEvent})

	rec := h.post(t, signer, body, "t135-activation-all-rejected-0001")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var receipt auditReceiptBody
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 0 || len(receipt.Rejected) != 1 {
		t.Fatalf("receipt = %+v, want accepted=0 rejected=1", receipt)
	}
	message := receipt.Rejected[0].Message
	for _, field := range []string{"EventTime", "RecordedAt", "sent_at"} {
		if !strings.Contains(message, field) {
			t.Fatalf("both-violation message = %q, want %s", message, field)
		}
	}
	if len(h.store.Events()) != 0 {
		t.Fatalf("all-rejected batch stored %d events", len(h.store.Events()))
	}
	if _, _, err := h.store.GetAuditEvent(context.Background(), receipt.Rejected[0].EventID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("rejected event lookup = %v, want ErrNotFound", err)
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch1); err != nil {
		t.Fatalf("all-rejected batch did not store audit_batches row: %v", err)
	}
	if head := h.store.ChainHead(); head.LastSeq != 0 || head.LastHash != audit.GenesisHash {
		t.Fatalf("all-rejected batch advanced chain: %+v", head)
	}

	replay := h.post(t, signer, body, "t135-activation-all-rejected-0001")
	if replay.Code != http.StatusAccepted {
		t.Fatalf("replay status = %d, want 202", replay.Code)
	}
	var replayReceipt auditReceiptBody
	if err := json.Unmarshal(replay.Body.Bytes(), &replayReceipt); err != nil {
		t.Fatal(err)
	}
	if replayReceipt.Accepted != 0 || len(replayReceipt.Rejected) != 1 ||
		replayReceipt.Rejected[0].Message != message {
		t.Fatalf("replay receipt = %+v, want same rejection", replayReceipt)
	}
	if len(h.store.Events()) != 0 {
		t.Fatalf("replay of all-rejected batch wrote events")
	}
}

func TestT135AuditActivationDuplicateConflictPrecedesTimeRejection(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	sentAt := "2026-12-15T06:45:00Z"

	seedEvent := t58Event(0, 300)
	if rec := h.post(t, signer, signer.batch(t, t58Batch1, []map[string]any{seedEvent}), "t135-seed-batch-0001"); rec.Code != http.StatusAccepted {
		t.Fatalf("seed status = %d: %s", rec.Code, rec.Body.String())
	}
	storedBefore := len(h.store.Events())
	headBefore := h.store.ChainHead()

	// Same event_id as the stored event, but a time-invalid activation event:
	// the whole-batch duplicate conflict must win (422, nothing written).
	conflictEvent := t135ActivationEvent(0, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	conflictBody := t135SignedBatch(t, signer, t58Batch2, sentAt, []map[string]any{conflictEvent})
	rec := h.post(t, signer, conflictBody, "t135-conflict-0001")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate conflict status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT")
	if len(h.store.Events()) != storedBefore || h.store.ChainHead() != headBefore {
		t.Fatal("conflicting batch changed stored events or chain")
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch2); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("conflicting batch wrote audit_batches row: %v", err)
	}

	// A repeated event_id inside one batch also conflicts as a whole batch even
	// though both occurrences would be rejected on timing.
	first := t135ActivationEvent(4, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	second := t135ActivationEvent(4, "SUCCEEDED", "2026-12-15T06:47:00Z", "2026-12-15T06:45:40Z")
	repeatedBody := t135SignedBatch(t, signer, t58Batch3, sentAt, []map[string]any{first, second})
	rec = h.post(t, signer, repeatedBody, "t135-conflict-0002")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("in-batch duplicate status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(h.store.Events()) != storedBefore || h.store.ChainHead() != headBefore {
		t.Fatal("in-batch duplicate changed stored events or chain")
	}
	if _, err := h.store.GetAuditBatch(context.Background(), t58Batch3); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("in-batch duplicate wrote audit_batches row: %v", err)
	}
}

func TestT135AuditActivationOffsetTimestampsAcceptedAndNormalized(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	// sent_at 06:31Z written with a +05:00 offset; EventTime 06:30Z with +05:00;
	// RecordedAt 06:30:05Z. Ordering is evaluated on parsed instants, not text.
	sentAt := "2026-12-15T11:31:00+05:00"
	accepted := t135ActivationEvent(0, "SUCCEEDED", "2026-12-15T11:30:00+05:00", "2026-12-15T06:30:05Z")
	// 11:31+05:00 is 06:31Z, after RecordedAt 06:30:05Z: per-event timing rejection.
	rejected := t135ActivationEvent(1, "FAILED", "2026-12-15T11:31:00+05:00", "2026-12-15T06:30:05Z")
	body := t135SignedBatch(t, signer, t58Batch1, sentAt, []map[string]any{accepted, rejected})
	rec := h.post(t, signer, body, "t135-activation-offset-0001")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var receipt auditReceiptBody
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 1 || len(receipt.Rejected) != 1 ||
		receipt.Rejected[0].EventID != rejected["EventID"] {
		t.Fatalf("receipt = %+v, want accepted=1 rejected=offset timing violation", receipt)
	}
	stored := h.store.Events()
	if len(stored) != 1 {
		t.Fatalf("stored events = %d, want 1", len(stored))
	}
	wantEventTime := time.Date(2026, 12, 15, 6, 30, 0, 0, time.UTC)
	wantRecorded := time.Date(2026, 12, 15, 6, 30, 5, 0, time.UTC)
	if !stored[0].EventTime.UTC().Equal(wantEventTime) || !stored[0].RecordedAt.UTC().Equal(wantRecorded) {
		t.Fatalf("stored instants = %s / %s", stored[0].EventTime, stored[0].RecordedAt)
	}
	batch, err := h.store.GetAuditBatch(context.Background(), t58Batch1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(batch.CanonicalBytes), `"sent_at":"2026-12-15T06:31:00Z"`) ||
		!strings.Contains(string(batch.CanonicalBytes), `"EventTime":"2026-12-15T06:30:00Z"`) ||
		strings.Contains(string(batch.CanonicalBytes), "+05:00") {
		t.Fatalf("canonical bytes did not normalize offsets to UTC RFC3339Nano: %s", batch.CanonicalBytes)
	}
}

func TestT135AuditActivationSchemaAndMalformedTimestampAreBatch400(t *testing.T) {
	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	sentAt := "2026-12-15T06:31:00Z"

	cases := []struct {
		name   string
		mutate func(event map[string]any)
	}{
		{
			name:   "missing entitlement id",
			mutate: func(event map[string]any) { delete(event, "Break_Glass_Entitlement_ID") },
		},
		{
			name:   "activation carries Certificate_Serial",
			mutate: func(event map[string]any) { event["Certificate_Serial"] = "1844674407370955161" },
		},
		{
			name:   "LOCAL_GRANT reauth method",
			mutate: func(event map[string]any) { event["Reauth_Method"] = "LOCAL_GRANT" },
		},
		{
			name: "malformed EventTime",
			mutate: func(event map[string]any) {
				event["EventTime"] = "2026-12-15 06:30:00"
			},
		},
		{
			name: "EventTime too many fractional digits",
			mutate: func(event map[string]any) {
				event["EventTime"] = "2026-12-15T06:30:00.1234567890Z"
			},
		},
	}
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := t135ActivationEvent(0, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z")
			tc.mutate(event)
			body := t135SignedBatch(t, signer, t58Batch1, sentAt, []map[string]any{event})
			rec := h.post(t, signer, body, idempotencyKeyFor(index))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
			requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusBadRequest, "VALIDATION_FAILED")
			if len(h.store.Events()) != 0 {
				t.Fatalf("schema-invalid batch wrote events: %d", len(h.store.Events()))
			}
			if _, err := h.store.GetAuditBatch(context.Background(), t58Batch1); !errors.Is(err, domain.ErrAuditBatchNotFound) {
				t.Fatalf("schema-invalid batch wrote audit_batches row: %v", err)
			}
		})
	}

	t.Run("non-activation carries BreakGlass field", func(t *testing.T) {
		event := t58Event(0, 300)
		event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
		body := t135SignedBatch(t, signer, t58Batch1, sentAt, []map[string]any{event})
		rec := h.post(t, signer, body, "t135-schema-non-activation")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		requireProblemCode(t, rec.Result(), rec.Body.Bytes(), http.StatusBadRequest, "VALIDATION_FAILED")
	})
}
