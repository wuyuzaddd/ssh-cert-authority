package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseBatchCanonicalizesAndVerifiesSignature(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := signedBatch(t, private, testDeviceUUID, 3, "2026-12-12T12:00:00+00:00")
	batch, err := ParseBatch(raw)
	if err != nil {
		t.Fatalf("ParseBatch: %v", err)
	}
	if batch.BatchID != "00000000-0000-4000-8000-000000000001" {
		t.Fatalf("batch id = %q", batch.BatchID)
	}
	if got := SHA256Hex(batch.CanonicalBytes); got != batch.Signature.BatchHash {
		t.Fatalf("canonical hash = %s, want signature hash %s", got, batch.Signature.BatchHash)
	}
	if err := VerifyBatchSignature(publicKeyPEM(t, public), batch); err != nil {
		t.Fatalf("VerifyBatchSignature: %v", err)
	}
}

func TestParseBatchTimestampOffsetsNormalizeIdentically(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	zulu, err := ParseBatch(signedBatch(t, private, testDeviceUUID, 1, "2026-12-12T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := ParseBatch(signedBatch(t, private, testDeviceUUID, 1, "2026-12-12T12:00:00+00:00"))
	if err != nil {
		t.Fatal(err)
	}
	if string(zulu.CanonicalBytes) != string(offset.CanonicalBytes) {
		t.Fatalf("canonical bytes differ:\n%s\n%s", zulu.CanonicalBytes, offset.CanonicalBytes)
	}
}

// T64: events[].Attestation.signed_at is inside the signed payload, so it must
// be normalized to UTC RFC3339Nano like the top-level event timestamps. A
// compliant device signing +08:00 must still verify after the server
// canonicalizes the same instant to Z.
func TestParseBatchNormalizesAttestationSignedAt(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	event := validEvent(0)
	event["Attestation"] = map[string]any{
		"signer":         "CLI",
		"signature":      base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"signed_at":      "2026-12-12T20:00:00+08:00",
		"nonce":          base64.StdEncoding.EncodeToString([]byte("nonce-1234")),
		"payload_sha256": strings.Repeat("a", 64),
	}
	raw := signedBatchForEvents(t, private, testDeviceUUID, "2026-12-12T12:00:00Z",
		[]map[string]any{event}, "2026-12-12T12:00:00Z")
	batch, err := ParseBatch(raw)
	if err != nil {
		t.Fatalf("ParseBatch: %v", err)
	}
	if !bytes.Contains(batch.CanonicalBytes, []byte(`"signed_at":"2026-12-12T12:00:00Z"`)) {
		t.Fatalf("canonical bytes do not contain the normalized signed_at: %s", batch.CanonicalBytes)
	}
	if bytes.Contains(batch.CanonicalBytes, []byte("+08:00")) {
		t.Fatalf("canonical bytes leaked a non-UTC offset: %s", batch.CanonicalBytes)
	}
	if err := VerifyBatchSignature(publicKeyPEM(t, public), batch); err != nil {
		t.Fatalf("VerifyBatchSignature: %v", err)
	}
}

// T64: signature.signed_at is outside the canonical payload, so its wire offset
// must not change batch_hash or the signed bytes.
func TestParseBatchSignatureSignedAtIsOutsidePayload(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	event := validEvent(0)
	zulu, err := ParseBatch(signedBatchForEvents(t, private, testDeviceUUID, "2026-12-12T12:00:00Z",
		[]map[string]any{event}, "2026-12-12T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := ParseBatch(signedBatchForEvents(t, private, testDeviceUUID, "2026-12-12T12:00:00Z",
		[]map[string]any{event}, "2026-12-12T20:00:00+08:00"))
	if err != nil {
		t.Fatal(err)
	}
	if string(zulu.CanonicalBytes) != string(offset.CanonicalBytes) {
		t.Fatalf("signature.signed_at changed canonical bytes:\n%s\n%s",
			zulu.CanonicalBytes, offset.CanonicalBytes)
	}
	if zulu.BatchHash != offset.BatchHash {
		t.Fatalf("signature.signed_at changed batch_hash: %s != %s", zulu.BatchHash, offset.BatchHash)
	}
}

func TestParseBatchRejectsTooManyEventsWithSentinel(t *testing.T) {
	raw := batchJSON(t, nil, testDeviceUUID, "2026-12-12T12:00:00Z", 501)
	if _, err := ParseBatch(raw); !errors.Is(err, ErrAuditBatchTooLarge) {
		t.Fatalf("error = %v, want ErrAuditBatchTooLarge", err)
	}
}

func TestParseBatchRejectsUnknownProperty(t *testing.T) {
	event := validEvent(0)
	event["NotAContractField"] = "x"
	raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
	if _, err := ParseBatch(raw); err == nil {
		t.Fatal("ParseBatch accepted an unknown event field")
	}
}

func TestParseBatchRejectsMissingRequiredField(t *testing.T) {
	event := validEvent(0)
	delete(event, "Target_IP")
	raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
	if _, err := ParseBatch(raw); err == nil {
		t.Fatal("ParseBatch accepted an event missing Target_IP")
	}
}

func TestVerifyBatchSignatureRejectsWrongHashAndSignature(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ParseBatch(signedBatch(t, private, testDeviceUUID, 1, "2026-12-12T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	badHash := *batch
	badHash.Signature.BatchHash = SHA256Hex([]byte("other"))
	if err := VerifyBatchSignature(publicKeyPEM(t, public), &badHash); err == nil {
		t.Fatal("bad batch hash was accepted")
	}
	badSignature := *batch
	badSignature.Signature.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := VerifyBatchSignature(publicKeyPEM(t, public), &badSignature); err == nil {
		t.Fatal("bad signature was accepted")
	}
}

func TestEventPayloadEqualIgnoresServerChainFields(t *testing.T) {
	left := []byte(`{"EventID":"a","Record_Hash":"one","Payload":1}`)
	right := []byte(`{"EventID":"a","Prev_Record_Hash":"two","Payload":1}`)
	if !EventPayloadEqual(left, right) {
		t.Fatal("server-owned chain fields changed payload equality")
	}
	different := []byte(`{"EventID":"a","Payload":2}`)
	if EventPayloadEqual(left, different) {
		t.Fatal("different payload compared equal")
	}
}

const testDeviceUUID = "60000000-0000-4000-8000-000000000001"

func signedBatch(t *testing.T, private ed25519.PrivateKey, keyID string, events int, sentAt string) []byte {
	t.Helper()
	raw := batchJSON(t, nil, keyID, sentAt, events)
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"batch_id":    root["batch_id"],
		"device_uuid": root["device_uuid"],
		"sent_at":     normalizeTestTimestamp(t, sentAt),
		"events":      root["events"],
	}
	canonical, err := CanonicalizeValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	root["signature"] = map[string]any{
		"algorithm":  "ED25519",
		"key_id":     keyID,
		"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
		"signed_at":  sentAt,
		"batch_hash": SHA256Hex(canonical),
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// signedBatchForEvents signs the payload with every timestamp normalized to
// UTC, while the body keeps the raw wire offsets. It pins the T64 rule that
// events[].Attestation.signed_at participates in canonicalization and that
// signature.signed_at does not.
func signedBatchForEvents(t *testing.T, private ed25519.PrivateKey, keyID, sentAt string,
	events []map[string]any, signatureSignedAt string) []byte {
	t.Helper()
	payloadEvents := make([]any, 0, len(events))
	for _, event := range events {
		payloadEvents = append(payloadEvents, canonicalTestEvent(t, event))
	}
	canonical, err := CanonicalizeValue(map[string]any{
		"batch_id":    "00000000-0000-4000-8000-000000000001",
		"device_uuid": keyID,
		"sent_at":     normalizeTestTimestamp(t, sentAt),
		"events":      payloadEvents,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    "00000000-0000-4000-8000-000000000001",
		"device_uuid": keyID,
		"sent_at":     sentAt,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     keyID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  signatureSignedAt,
			"batch_hash": SHA256Hex(canonical),
		},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func canonicalTestEvent(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var cloned map[string]any
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"EventTime", "RecordedAt"} {
		if text, ok := cloned[key].(string); ok {
			cloned[key] = normalizeTestTimestamp(t, text)
		}
	}
	if attestation, ok := cloned["Attestation"].(map[string]any); ok {
		if text, ok := attestation["signed_at"].(string); ok {
			attestation["signed_at"] = normalizeTestTimestamp(t, text)
		}
	}
	return cloned
}

func batchJSON(t *testing.T, events []map[string]any, deviceUUID, sentAt string, count int) []byte {
	t.Helper()
	if events == nil {
		events = make([]map[string]any, 0, count)
		for i := 0; i < count; i++ {
			events = append(events, validEvent(i))
		}
	}
	body := map[string]any{
		"batch_id":    "00000000-0000-4000-8000-000000000001",
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     deviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
			"signed_at":  sentAt,
			"batch_hash": SHA256Hex([]byte("placeholder")),
		},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func validEvent(index int) map[string]any {
	at := time.Date(2026, 12, 12, 12, 0, index, 0, time.UTC).Format(time.RFC3339Nano)
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("10000000-0000-4000-8000-%012d", index+1),
		"RequestID":          fmt.Sprintf("20000000-0000-4000-8000-%012d", index+1),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at,
		"RecordedAt":         at,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "30000000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "40000000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "win-alice",
		"Initiator_IP":       "10.0.0.10",
		"Initiator_Platform": "WINDOWS",
		"Target_UUID":        "50000000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
}

func normalizeTestTimestamp(t *testing.T, value string) string {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}

func publicKeyPEM(t *testing.T, public ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
