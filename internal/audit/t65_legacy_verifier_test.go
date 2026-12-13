package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// TestT65LegacyBatchWithValidSignatureAndUnrelatedEventIsRejected is the
// regression test for the legacy verifier hole: a correctly signed batch
// payload can be attached to a chain envelope whose event is not a member of
// that batch. VerifyEnvelopes only checks the chain, so it must fail closed on
// every legacy signed-batch envelope instead of reporting "verified".
func TestT65LegacyBatchWithValidSignatureAndUnrelatedEventIsRejected(t *testing.T) {
	event := t57ChainedEvents(t, 1)[0]
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	envelope := audit.Envelope{
		Event:          projected,
		ChainSeq:       event.ChainSeq,
		PrevRecordHash: event.PrevRecordHash,
		RecordHash:     event.RecordHash,
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The signed canonical batch names an event that is not in the stream.
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    "55555555-5555-4555-8555-555555555555",
		"device_uuid": "66666666-6666-4666-8666-666666666666",
		"sent_at":     "2026-12-12T09:32:00Z",
		"events": []any{map[string]any{
			"EventID":       "99999999-9999-4999-8999-999999999999",
			"EventType":     "APPROVAL_GRANTED",
			"EventTime":     "2026-12-12T09:31:00Z",
			"RecordedAt":    "2026-12-12T09:31:01Z",
			"SchemaVersion": "1.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope.Batch = &audit.BatchEnvelope{
		BatchID:        "55555555-5555-4555-8555-555555555555",
		DeviceUUID:     "66666666-6666-4666-8666-666666666666",
		CanonicalBytes: base64.StdEncoding.EncodeToString(canonical),
		Signature: audit.BatchSignature{
			Algorithm: "ED25519",
			KeyID:     "66666666-6666-4666-8666-666666666666",
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			BatchHash: audit.SHA256Hex(canonical),
		},
	}

	issue := audit.VerifyEnvelopes([]audit.Envelope{envelope}, audit.GenesisAnchor(),
		t65PublicKeyPEM(t, public))
	if issue == nil {
		t.Fatal("a legacy signed batch with an unrelated event was reported as verified")
	}
	if issue.Kind != audit.BreakLegacyBatch {
		t.Fatalf("issue kind = %s, want %s (%v)", issue.Kind, audit.BreakLegacyBatch, issue)
	}
	if issue.Index != 0 || issue.ChainSeq != envelope.ChainSeq {
		t.Fatalf("issue position = index %d chain_seq %d, want 0/%d",
			issue.Index, issue.ChainSeq, envelope.ChainSeq)
	}
}

// TestT65LegacyUnsignedChainOnlyStillVerifies makes sure the fail-closed change
// did not reject a legacy stream that carries no batch provenance at all.
func TestT65LegacyUnsignedChainOnlyStillVerifies(t *testing.T) {
	events := t57ChainedEvents(t, 2)
	envelopes := make([]audit.Envelope, 0, len(events))
	for _, event := range events {
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		envelopes = append(envelopes, audit.Envelope{
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: event.PrevRecordHash,
			RecordHash:     event.RecordHash,
		})
	}
	if issue := audit.VerifyEnvelopes(envelopes, audit.GenesisAnchor(), ""); issue != nil {
		t.Fatalf("unsigned legacy chain failed verification: %v", issue)
	}
}

// t65PublicKeyPEM renders an Ed25519 public key as PKIX PEM.
func t65PublicKeyPEM(t *testing.T, public ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
