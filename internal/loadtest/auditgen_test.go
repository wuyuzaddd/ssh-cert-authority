package loadtest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func TestAuditBatchBuilderProducesValidSignedUniqueBatches(t *testing.T) {
	ds := newTestDataset(t, "smoke")
	builder, err := NewAuditBatchBuilder(ds, ds.Profile.Subjects+3, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 123456789, time.UTC)
	b1, err := builder.Build(1, 5, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(b1.EventIDs) != 5 {
		t.Fatalf("event IDs = %d, want 5", len(b1.EventIDs))
	}
	parsed, err := audit.ParseBatch(b1.Body)
	if err != nil {
		t.Fatalf("server parser rejected generated batch: %v", err)
	}
	if parsed.BatchID != b1.BatchID || parsed.BatchHash != b1.BatchHash {
		t.Fatalf("parsed ids/hash mismatch: %+v vs %+v", parsed, b1)
	}
	identity, err := ds.DeviceIdentity(ds.Profile.Subjects + 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.VerifyBatchSignature(identity.SigningPublicKeyPEM, parsed); err != nil {
		t.Fatalf("batch signature invalid: %v", err)
	}
	if parsed.Signature.KeyID != identity.UUID {
		t.Fatalf("signature key_id = %q, want device UUID", parsed.Signature.KeyID)
	}
	seen := map[string]bool{}
	for i, id := range b1.EventIDs {
		if seen[id] {
			t.Fatalf("duplicate event id in batch: %s", id)
		}
		seen[id] = true
		if id != parsed.Events[i].EventID {
			t.Fatalf("event id %d = %q, parsed %q", i, id, parsed.Events[i].EventID)
		}
	}
	b2, err := builder.Build(2, 5, now)
	if err != nil {
		t.Fatal(err)
	}
	if b2.BatchID == b1.BatchID {
		t.Fatal("batch IDs repeated across batches")
	}
	for i := range b2.EventIDs {
		if seen[b2.EventIDs[i]] {
			t.Fatalf("event id %d repeated across batches", i)
		}
		seen[b2.EventIDs[i]] = true
	}
	// Same inputs are deterministic.
	b1again, err := builder.Build(1, 5, now)
	if err != nil {
		t.Fatal(err)
	}
	if string(b1again.Body) != string(b1.Body) || b1again.BatchID != b1.BatchID {
		t.Fatal("batch generation is not deterministic")
	}
	var wire map[string]any
	if err := json.Unmarshal(b1.Body, &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire) != 5 {
		t.Fatalf("batch JSON keys = %d, want 5", len(wire))
	}
}

func TestAuditBatchBuilderRejectsInvalidBatchSize(t *testing.T) {
	ds := newTestDataset(t, "smoke")
	builder, err := NewAuditBatchBuilder(ds, ds.Profile.Subjects+3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Build(1, 0, time.Now()); err == nil {
		t.Fatal("zero-sized batch accepted")
	}
	if _, err := builder.Build(1, audit.MaxAuditBatchEvents+1, time.Now()); err == nil {
		t.Fatal("oversized batch accepted")
	}
}
