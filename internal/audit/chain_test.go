package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

const (
	t57EventID1   = "11111111-1111-4111-8111-111111111111"
	t57EventID2   = "44444444-4444-4444-8444-444444444444"
	t57RequestID  = "22222222-2222-4222-8222-222222222222"
	t57SubjectID  = "33333333-3333-4333-8333-333333333333"
	t57Reason     = "ok"
	t57HashFirst  = "76c752aae843f9b1603b26fba21670bdfaef1c307350088ac69dd85889531751"
	t57HashSecond = "00c85416b57cce87c86c7ac0903cb7d8ad2eeff68b02bdc1d24e8eceeeacb75b"
)

func t57FirstEvent() audit.Event {
	return audit.Event{
		EventID:       t57EventID1,
		SchemaVersion: "1.0",
		RequestID:     t57RequestID,
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC),
		RecordedAt:    time.Date(2026, 12, 12, 9, 30, 1, 0, time.UTC),
		Payload:       []byte(`{"Subject_UUID":"` + t57SubjectID + `","TTL_Seconds":300}`),
	}
}

func t57SecondEvent() audit.Event {
	return audit.Event{
		EventID:       t57EventID2,
		SchemaVersion: "1.0",
		RequestID:     t57RequestID,
		EventType:     audit.EventTypeApprovalGranted,
		EventTime:     time.Date(2026, 12, 12, 9, 31, 0, 0, time.UTC),
		RecordedAt:    time.Date(2026, 12, 12, 9, 31, 1, 0, time.UTC),
		Payload:       []byte(`{"Decision_Reason":"` + t57Reason + `"}`),
	}
}

// TestRecordHashKnownVectors pins the S7 preimage and hash to literals produced
// independently (RFC 8785 JCS + SHA-256) from the projected contract event plus
// Prev_Record_Hash. Any field-order, whitespace, number or escaping change
// breaks these vectors.
func TestRecordHashKnownVectors(t *testing.T) {
	first, err := audit.ProjectEvent(t57FirstEvent())
	if err != nil {
		t.Fatalf("project first event: %v", err)
	}
	gotFirst, err := audit.RecordHash(first, audit.GenesisHash)
	if err != nil {
		t.Fatalf("hash first event: %v", err)
	}
	if gotFirst != t57HashFirst {
		t.Fatalf("first record hash = %s, want %s", gotFirst, t57HashFirst)
	}

	second, err := audit.ProjectEvent(t57SecondEvent())
	if err != nil {
		t.Fatalf("project second event: %v", err)
	}
	gotSecond, err := audit.RecordHash(second, gotFirst)
	if err != nil {
		t.Fatalf("hash second event: %v", err)
	}
	if gotSecond != t57HashSecond {
		t.Fatalf("second record hash = %s, want %s", gotSecond, t57HashSecond)
	}
}

// TestRecordHashExcludesSelf ensures the stored Record_Hash (whether it came
// from a payload or from an earlier write) never feeds its own preimage.
func TestRecordHashExcludesSelf(t *testing.T) {
	first, err := audit.ProjectEvent(t57FirstEvent())
	if err != nil {
		t.Fatalf("project event: %v", err)
	}
	withSelf := t57FirstEvent()
	withSelf.RecordHash = strings.Repeat("a", 64)
	withSelf.PrevRecordHash = strings.Repeat("b", 64)
	projected, err := audit.ProjectEvent(withSelf)
	if err != nil {
		t.Fatalf("project event with chain fields: %v", err)
	}

	want, err := audit.RecordHash(first, audit.GenesisHash)
	if err != nil {
		t.Fatalf("hash clean event: %v", err)
	}
	got, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatalf("hash event with chain fields: %v", err)
	}
	if got != want {
		t.Fatalf("Record_Hash/Prev_Record_Hash changed the preimage: got %s want %s", got, want)
	}
}

// TestVerifyChainGenesisSingleAndTwo builds the chain with the public hashing
// seam and expects a clean run from genesis through two records.
func TestVerifyChainGenesisSingleAndTwo(t *testing.T) {
	events := t57ChainedEvents(t, 2)

	if issue := audit.VerifyChain(nil, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("empty chain reported a break: %v", issue)
	}
	if issue := audit.VerifyChain(events[:1], audit.GenesisAnchor()); issue != nil {
		t.Fatalf("single-record chain reported a break: %v", issue)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("two-record chain reported a break: %v", issue)
	}
	head := audit.ChainHeadOf(events)
	if head.LastSeq != 2 || head.LastHash != events[1].RecordHash {
		t.Fatalf("head = %+v, want seq 2 hash %s", head, events[1].RecordHash)
	}
	if issue := audit.VerifyChainHead(events, audit.GenesisAnchor(), head); issue != nil {
		t.Fatalf("head verification reported a break: %v", issue)
	}
}

// TestVerifyChainFromPurgeAnchor proves the verifier resumes at
// audit_chain.start_seq/start_hash instead of assuming seq 1, and still
// rejects streams that begin before the anchor.
func TestVerifyChainFromPurgeAnchor(t *testing.T) {
	events := t57ChainedEvents(t, 4)
	anchor := audit.ChainAnchor{StartSeq: 3, StartHash: events[1].RecordHash}

	if issue := audit.VerifyChain(events[2:], anchor); issue != nil {
		t.Fatalf("chain from purge anchor failed: %v", issue)
	}
	head := audit.ChainHeadOf(events)
	if issue := audit.VerifyChainHead(events[2:], anchor, head); issue != nil {
		t.Fatalf("head verification from purge anchor failed: %v", issue)
	}
	if issue := audit.VerifyChain(events, anchor); issue == nil || issue.Kind != audit.BreakSequence {
		t.Fatalf("pre-anchor records = %+v, want sequence break", issue)
	}
	if issue := audit.VerifyChain(events[1:], anchor); issue == nil || issue.Kind != audit.BreakSequence {
		t.Fatalf("record before anchor = %+v, want sequence break at seq 3", issue)
	}
}

// TestVerifyChainFullyPurged proves an empty hot table verifies against the
// anchor carried forward after the purge, while a different head is still a
// detectable tail deletion.
func TestVerifyChainFullyPurged(t *testing.T) {
	events := t57ChainedEvents(t, 3)
	head := audit.ChainHeadOf(events)
	anchor := audit.ChainAnchor{StartSeq: 4, StartHash: events[2].RecordHash}

	if issue := audit.VerifyChain(nil, anchor); issue != nil {
		t.Fatalf("fully purged chain reported a break: %v", issue)
	}
	if issue := audit.VerifyChainHead(nil, anchor, head); issue != nil {
		t.Fatalf("fully purged head verification failed: %v", issue)
	}
	if got := anchor.Head(); got != head {
		t.Fatalf("anchor head = %+v, want %+v", got, head)
	}
	wrongHead := audit.ChainHead{LastSeq: head.LastSeq + 1, LastHash: strings.Repeat("a", 64)}
	if issue := audit.VerifyChainHead(nil, anchor, wrongHead); issue == nil || issue.Kind != audit.BreakHead {
		t.Fatalf("empty chain with wrong head = %+v, want head break", issue)
	}
}

// TestVerifyChainRejectsTamperedAnchor covers both anchor fields: a different
// predecessor hash breaks the first surviving record and a shifted start_seq
// breaks sequence numbering. A malformed anchor is reported, not trusted.
func TestVerifyChainRejectsTamperedAnchor(t *testing.T) {
	events := t57ChainedEvents(t, 3)
	records := events[1:]
	good := audit.ChainAnchor{StartSeq: 2, StartHash: events[0].RecordHash}
	if issue := audit.VerifyChain(records, good); issue != nil {
		t.Fatalf("valid anchor failed: %v", issue)
	}

	badHash := audit.ChainAnchor{StartSeq: 2, StartHash: strings.Repeat("a", 64)}
	if issue := audit.VerifyChain(records, badHash); issue == nil || issue.Kind != audit.BreakPrevHash || issue.ChainSeq != 2 {
		t.Fatalf("tampered anchor hash = %+v, want prev hash break at seq 2", issue)
	}

	badSeq := audit.ChainAnchor{StartSeq: 3, StartHash: events[0].RecordHash}
	if issue := audit.VerifyChain(records, badSeq); issue == nil || issue.Kind != audit.BreakSequence {
		t.Fatalf("tampered anchor seq = %+v, want sequence break", issue)
	}

	malformed := audit.ChainAnchor{StartSeq: 2, StartHash: "not-a-hash"}
	if issue := audit.VerifyChain(records, malformed); issue == nil || issue.Kind != audit.BreakPrevHash {
		t.Fatalf("malformed anchor hash = %+v, want prev hash break", issue)
	}
}

// TestVerifyEnvelopesFromPurgeAnchor covers the offline JSONL path after the
// WORM retention purge removed the first envelopes.
func TestVerifyEnvelopesFromPurgeAnchor(t *testing.T) {
	events := t57ChainedEvents(t, 3)
	envelopes := make([]audit.Envelope, 0, len(events))
	for _, event := range events {
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatalf("project event: %v", err)
		}
		envelopes = append(envelopes, audit.Envelope{
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: event.PrevRecordHash,
			RecordHash:     event.RecordHash,
		})
	}
	anchor := audit.ChainAnchor{StartSeq: 3, StartHash: events[1].RecordHash}
	if issue := audit.VerifyEnvelopes(envelopes[2:], anchor, ""); issue != nil {
		t.Fatalf("envelopes from purge anchor failed: %v", issue)
	}
	if issue := audit.VerifyEnvelopes(nil, anchor, ""); issue != nil {
		t.Fatalf("empty envelope stream failed: %v", issue)
	}
	if issue := audit.VerifyEnvelopes(envelopes[1:], anchor, ""); issue == nil || issue.Kind != audit.BreakSequence {
		t.Fatalf("envelope before anchor = %+v, want sequence break", issue)
	}
}

func TestVerifyChainDetectsTamper(t *testing.T) {
	events := t57ChainedEvents(t, 2)
	tampered := append([]audit.Event(nil), events...)
	tampered[0].Payload = []byte(`{"Subject_UUID":"` + t57SubjectID + `","TTL_Seconds":301}`)

	issue := audit.VerifyChain(tampered, audit.GenesisAnchor())
	if issue == nil {
		t.Fatal("tampered chain passed verification")
	}
	if issue.ChainSeq != 1 || issue.Kind != audit.BreakRecordHash {
		t.Fatalf("break = %+v, want record_hash break at seq 1", issue)
	}
}

func TestVerifyChainDetectsDeletedMiddleAndLast(t *testing.T) {
	events := t57ChainedEvents(t, 3)
	deletedMiddle := []audit.Event{events[0], events[2]}
	if issue := audit.VerifyChain(deletedMiddle, audit.GenesisAnchor()); issue == nil || issue.ChainSeq != 3 {
		t.Fatalf("deleted middle break = %+v, want seq 3", issue)
	}

	head := audit.ChainHeadOf(events)
	deletedLast := events[:2]
	if issue := audit.VerifyChain(deletedLast, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("internal chain without head should be contiguous: %v", issue)
	}
	issue := audit.VerifyChainHead(deletedLast, audit.GenesisAnchor(), head)
	if issue == nil || issue.Kind != audit.BreakHead {
		t.Fatalf("deleted last break = %+v, want head break", issue)
	}
}

func TestVerifyChainReportsFirstBreak(t *testing.T) {
	events := t57ChainedEvents(t, 3)
	tampered := append([]audit.Event(nil), events...)
	tampered[1].Payload = []byte(`{"Decision_Reason":"changed"}`)
	tampered[2].Payload = []byte(`{"Decision_Reason":"also changed"}`)

	issue := audit.VerifyChain(tampered, audit.GenesisAnchor())
	if issue == nil || issue.ChainSeq != 2 {
		t.Fatalf("first break = %+v, want seq 2", issue)
	}
}

func TestVerifyChainDetectsBadGenesisAndContiguity(t *testing.T) {
	events := t57ChainedEvents(t, 1)
	badGenesis := append([]audit.Event(nil), events...)
	badGenesis[0].PrevRecordHash = strings.Repeat("f", 64)
	if issue := audit.VerifyChain(badGenesis, audit.GenesisAnchor()); issue == nil || issue.Kind != audit.BreakPrevHash {
		t.Fatalf("bad genesis break = %+v, want prev hash break", issue)
	}

	gap := append([]audit.Event(nil), events...)
	gap[0].ChainSeq = 2
	if issue := audit.VerifyChain(gap, audit.GenesisAnchor()); issue == nil || issue.Kind != audit.BreakSequence {
		t.Fatalf("gap break = %+v, want sequence break", issue)
	}
}

// t57ChainedEvents builds valid events through the public projection/hash seam.
func t57ChainedEvents(t *testing.T, count int) []audit.Event {
	t.Helper()
	templates := []audit.Event{t57FirstEvent(), t57SecondEvent()}
	prev := audit.GenesisHash
	out := make([]audit.Event, 0, count)
	for i := 0; i < count; i++ {
		event := templates[i%len(templates)]
		if i >= len(templates) {
			event.EventID = strings.Repeat("0", 7) + string(rune('a'+i)) + "-0000-4000-8000-000000000000"
		}
		event.ChainSeq = int64(i + 1)
		event.PrevRecordHash = prev
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatalf("project event %d: %v", i, err)
		}
		hash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatalf("hash event %d: %v", i, err)
		}
		event.RecordHash = hash
		prev = hash
		out = append(out, event)
	}
	return out
}

// TestEnvelopeJSONLUnsignedChainVerifiesAndLegacyBatchIsRejected covers T65:
// an unsigned chain-only legacy stream still verifies, while any legacy
// envelope that carries a batch is rejected as unverifiable. The legacy batch
// format repeats the signed payload per line but cannot prove event membership,
// so it is never reported as verified.
func TestEnvelopeJSONLUnsignedChainVerifiesAndLegacyBatchIsRejected(t *testing.T) {
	events := t57ChainedEvents(t, 2)
	envs := make([]audit.Envelope, 0, len(events))
	for _, event := range events {
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatalf("project event: %v", err)
		}
		envs = append(envs, audit.Envelope{
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: event.PrevRecordHash,
			RecordHash:     event.RecordHash,
		})
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	canonical := []byte(`{"batch_id":"55555555-5555-4555-8555-555555555555","device_uuid":"66666666-6666-4666-8666-666666666666","event_ids":["` + t57EventID1 + `","` + t57EventID2 + `"],"sent_at":"2026-12-12T09:32:00Z"}`)
	signed := append([]audit.Envelope(nil), envs...)
	signed[0].Batch = &audit.BatchEnvelope{
		BatchID:        "55555555-5555-4555-8555-555555555555",
		DeviceUUID:     "66666666-6666-4666-8666-666666666666",
		CanonicalBytes: base64.StdEncoding.EncodeToString(canonical),
		Signature: audit.BatchSignature{
			Algorithm: "ED25519",
			KeyID:     "device-key",
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
			BatchHash: audit.SHA256Hex(canonical),
		},
	}

	lines := make([]string, 0, len(signed))
	for _, env := range signed {
		encoded, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(encoded))
	}
	read, err := audit.DecodeEnvelopeJSONL(strings.NewReader(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatalf("decode JSONL: %v", err)
	}
	if len(read) != len(signed) {
		t.Fatalf("decoded %d envelopes, want %d", len(read), len(signed))
	}

	// The unsigned chain-only prefix is what a legacy export without batch
	// provenance looks like, and it still verifies.
	if issue := audit.VerifyEnvelopes(envs, audit.GenesisAnchor(), t57PublicKeyPEM(t, publicKey)); issue != nil {
		t.Fatalf("unsigned legacy chain failed verification: %v", issue)
	}

	// A valid signature is not enough: the legacy signed-batch format is
	// unverifiable offline.
	if issue := audit.VerifyEnvelopes(read, audit.GenesisAnchor(), t57PublicKeyPEM(t, publicKey)); issue == nil || issue.Kind != audit.BreakLegacyBatch {
		t.Fatalf("legacy signed batch issue = %+v, want %s", issue, audit.BreakLegacyBatch)
	}

	// Tampered batch metadata is still rejected for the same reason, not
	// partially checked.
	tampered := append([]audit.Envelope(nil), read...)
	batchCopy := *tampered[0].Batch
	tampered[0].Batch = &batchCopy
	tampered[0].Batch.CanonicalBytes = base64.StdEncoding.EncodeToString([]byte(`{"batch_id":"x"}`))
	if issue := audit.VerifyEnvelopes(tampered, audit.GenesisAnchor(), t57PublicKeyPEM(t, publicKey)); issue == nil || issue.Kind != audit.BreakLegacyBatch {
		t.Fatalf("tampered legacy batch issue = %+v, want %s", issue, audit.BreakLegacyBatch)
	}

	// A broken chain is still reported as a chain break before the batch is
	// considered, so operators see the real integrity failure.
	badChain := append([]audit.Envelope(nil), envs...)
	badChain[1].Event = json.RawMessage(`{"EventID":"` + t57EventID2 + `","EventType":"APPROVAL_GRANTED"}`)
	if issue := audit.VerifyEnvelopes(badChain, audit.GenesisAnchor(), t57PublicKeyPEM(t, publicKey)); issue == nil || issue.Kind != audit.BreakRecordHash {
		t.Fatalf("tampered event issue = %+v, want record hash break", issue)
	}
}

func t57PublicKeyPEM(t *testing.T, publicKey ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
